package cryptox

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func mustIP(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("bad test IP %q: %v", s, err)
	}
	return a
}

type pair struct {
	a, b     *Keypair
	ipA, ipB netip.Addr
}

func newPair(t *testing.T) *pair {
	t.Helper()
	a, err := NewKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return &pair{a: a, b: b, ipA: mustIP(t, "10.0.0.1"), ipB: mustIP(t, "10.0.0.2")}
}

func params(ours *Keypair, theirs []byte, ourIP, theirIP netip.Addr, name string, psk []byte) SessionParams {
	return SessionParams{
		OurStatic:      ours,
		TheirStatic:    theirs,
		RoomID:         "room-fixed-id",
		RoomCode:       "ABC123",
		OurVirtualIP:   ourIP,
		TheirVirtualIP: theirIP,
		OurName:        name,
		PSK:            psk,
	}
}

// complete runs the full handshake between two prepared parameter sets and
// returns both sessions. The initiator is chosen by static-key ordering, which
// is what the implementation itself decides, so the test mirrors production.
func complete(t *testing.T, initP, respP SessionParams) (initSess, respSess *Session, initErr, respErr error) {
	t.Helper()
	in, err := NewInitiator(initP)
	if err != nil {
		t.Fatalf("NewInitiator: %v", err)
	}
	rn, err := NewResponder(respP)
	if err != nil {
		t.Fatalf("NewResponder: %v", err)
	}
	m1, err := in.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	m2, respSess, err := rn.Handle(m1)
	if err != nil {
		return nil, nil, nil, err
	}
	initSess, err = in.Finish(m2)
	if err != nil {
		return nil, nil, err, nil
	}
	return initSess, respSess, nil, nil
}

func (p *pair) handshake(t *testing.T, psk []byte) (*Session, *Session) {
	t.Helper()
	aInit := weInitiate(p.a.Public, p.b.Public)
	var initP, respP SessionParams
	if aInit {
		initP = params(p.a, p.b.Public, p.ipA, p.ipB, "alice", psk)
		respP = params(p.b, p.a.Public, p.ipB, p.ipA, "bob", psk)
	} else {
		initP = params(p.b, p.a.Public, p.ipB, p.ipA, "bob", psk)
		respP = params(p.a, p.b.Public, p.ipA, p.ipB, "alice", psk)
	}
	init, resp, initErr, respErr := complete(t, initP, respP)
	if respErr != nil {
		t.Fatalf("responder: %v", respErr)
	}
	if initErr != nil {
		t.Fatalf("initiator: %v", initErr)
	}
	// The side that sent first is the one whose name is "alice" only when a
	// sorts first; assert against the actual sessions rather than a guess.
	if init.PeerName != "bob" && init.PeerName != "alice" {
		t.Fatalf("unexpected peer name %q", init.PeerName)
	}
	return init, resp
}

// TestHandshakeAgreement is the core invariant: after the exchange, each side's
// transmit key must equal the other side's receive key.
func TestHandshakeAgreement(t *testing.T) {
	p := newPair(t)
	init, resp := p.handshake(t, []byte("correct horse"))

	if !bytes.Equal(init.TxKey, resp.RxKey) {
		t.Error("initiator tx != responder rx")
	}
	if !bytes.Equal(init.RxKey, resp.TxKey) {
		t.Error("initiator rx != responder tx")
	}
	if init.PeerID != p.b.ID && init.PeerID != p.a.ID {
		t.Error("initiator session has an unknown peer id")
	}
	if init.PeerID == resp.PeerID {
		t.Error("both sessions claim the same peer id")
	}
	if init.PeerName == resp.PeerName {
		t.Errorf("names collided: both %q", init.PeerName)
	}
	if !init.BoundPSK {
		t.Error("BoundPSK not set despite a room password")
	}
	// Transport numbering must interlock: where one side starts transmitting
	// is exactly where the other starts accepting. Getting this wrong makes
	// the first data frame look like a replay.
	if init.TxSeq != resp.RxSeq {
		t.Errorf("initiator tx start %d != responder rx start %d", init.TxSeq, resp.RxSeq)
	}
	if resp.TxSeq != init.RxSeq {
		t.Errorf("responder tx start %d != initiator rx start %d", resp.TxSeq, init.RxSeq)
	}
}

// TestHandshakeKeysAreForwardSecret checks the ephemerals actually contribute:
// re-running the handshake with the same identities must yield different keys.
func TestHandshakeKeysAreForwardSecret(t *testing.T) {
	p := newPair(t)
	psk := []byte("correct horse")
	a, _ := p.handshake(t, psk)
	b, _ := p.handshake(t, psk)
	if bytes.Equal(a.TxKey, b.TxKey) {
		t.Fatal("handshake is deterministic: ephemerals are not mixed in")
	}
}

func TestHandshakeRejectsWrongPSK(t *testing.T) {
	p := newPair(t)
	aInit := weInitiate(p.a.Public, p.b.Public)
	var initP, respP SessionParams
	if aInit {
		initP = params(p.a, p.b.Public, p.ipA, p.ipB, "a", []byte("right"))
		respP = params(p.b, p.a.Public, p.ipB, p.ipA, "b", []byte("wrong"))
	} else {
		initP = params(p.b, p.a.Public, p.ipB, p.ipA, "b", []byte("right"))
		respP = params(p.a, p.b.Public, p.ipA, p.ipB, "a", []byte("wrong"))
	}
	if _, _, _, err := complete(t, initP, respP); err == nil {
		t.Fatal("responder accepted a mismatched room password")
	}
}

// TestHandshakeDetectsKeySubstitutionBySignalling covers the attack the room
// password exists to stop. A hostile server tells both real peers that the
// other holds the attacker's key. Each then brings its own genuine private key
// to an ECDH against a public key it does not own, so the derived keys diverge
// and the authenticated hello cannot be produced.
func TestHandshakeDetectsKeySubstitutionBySignalling(t *testing.T) {
	p := newPair(t)
	psk := []byte("correct horse")
	attacker, err := NewKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// Both peers were handed attacker.Public as the other side's identity.
	aliceP := params(p.a, attacker.Public, p.ipA, p.ipB, "a", psk)
	bobP := params(p.b, attacker.Public, p.ipB, p.ipA, "b", psk)
	if weInitiate(p.a.Public, p.b.Public) {
		if _, _, _, err := complete(t, aliceP, bobP); err == nil {
			t.Fatal("substituted static key went undetected")
		}
	} else {
		if _, _, _, err := complete(t, bobP, aliceP); err == nil {
			t.Fatal("substituted static key went undetected")
		}
	}
}

func TestHandshakeDetectsVirtualIPPoaching(t *testing.T) {
	p := newPair(t)
	psk := []byte("correct horse")
	// The responder believes the initiator holds .1; the hello claims .99,
	// which is how an unassigned member would try to enter the room.
	initP := params(p.a, p.b.Public, mustIP(t, "10.0.0.99"), p.ipB, "a", psk)
	if _, _, _, err := complete(t, initP, params(p.b, p.a.Public, p.ipB, p.ipA, "b", psk)); err == nil {
		t.Fatal("virtual IP mismatch went undetected")
	}
}

func TestHandshakeUnauthenticatedRoomStillCompletes(t *testing.T) {
	p := newPair(t)
	init, resp := p.handshake(t, nil)
	if init.BoundPSK {
		t.Error("password-less room must report identity as unverified")
	}
	if !bytes.Equal(init.TxKey, resp.RxKey) {
		t.Error("password-less handshake failed to agree on keys")
	}
}

// TestInitiatorSurvivesAForgedMessage2 is why Finish verifies the reply before
// it advances the transcript. The netcore planner keeps sending message 1 while
// it waits, so a message 2 that cannot be authenticated arrives next to the
// genuine one; committing the mix for the forgery would leave the real reply
// unverifiable and one spoofed packet would cost a whole handshake.
func TestInitiatorSurvivesAForgedMessage2(t *testing.T) {
	p := newPair(t)
	psk := []byte("correct horse")

	init, err := NewInitiator(params(p.a, p.b.Public, p.ipA, p.ipB, "a", psk))
	if err != nil {
		t.Fatalf("initiator: %v", err)
	}
	msg1, err := init.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	resp, err := NewResponder(params(p.b, p.a.Public, p.ipB, p.ipA, "b", psk))
	if err != nil {
		t.Fatalf("responder: %v", err)
	}
	msg2, respSess, err := resp.Handle(msg1)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}

	// A message 2 with an ephemeral key of its own and a ciphertext that can
	// only fail the tag: the shape a forgery has when it reaches us.
	eph, err := NewKeypair()
	if err != nil {
		t.Fatalf("forged keypair: %v", err)
	}
	forged := append(append([]byte(nil), eph.Public...), make([]byte, len(msg2)-32)...)
	if _, err := init.Finish(forged); err == nil {
		t.Fatal("initiator accepted a message 2 that was never authenticated")
	}

	initSess, err := init.Finish(msg2)
	if err != nil {
		t.Fatalf("the genuine message 2 failed after a rejected one: %v", err)
	}
	if !bytes.Equal(initSess.TxKey, respSess.RxKey) || !bytes.Equal(initSess.RxKey, respSess.TxKey) {
		t.Fatal("keys disagree after the handshake recovered")
	}
}

func newCiphers(t *testing.T) (*Cipher, *Cipher, ShortID, ShortID) {
	t.Helper()
	p := newPair(t)
	aInit := weInitiate(p.a.Public, p.b.Public)
	initKP, respKP := p.a, p.b
	initIP, respIP := p.ipA, p.ipB
	initName, respName := "alice", "bob"
	if !aInit {
		initKP, respKP = p.b, p.a
		initIP, respIP = p.ipB, p.ipA
		initName, respName = respName, initName
	}
	init, resp, initErr, respErr := complete(t,
		params(initKP, respKP.Public, initIP, respIP, initName, []byte("psk")),
		params(respKP, initKP.Public, respIP, initIP, respName, []byte("psk")))
	if respErr != nil {
		t.Fatal(respErr)
	}
	if initErr != nil {
		t.Fatal(initErr)
	}
	tx, err := NewCipher(init, initKP.ID)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewCipher(resp, respKP.ID)
	if err != nil {
		t.Fatal(err)
	}
	return tx, rx, initKP.ID, respKP.ID
}

func TestFrameRoundTrip(t *testing.T) {
	tx, rx, txID, _ := newCiphers(t)
	want := []byte("hello tunp2p")
	pkt, err := tx.Seal(KindData, 0, want)
	if err != nil {
		t.Fatal(err)
	}
	f, err := rx.Open(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if f.Kind != KindData || !bytes.Equal(f.Body, want) {
		t.Fatalf("got %+v", f)
	}
	if f.Sender != txID {
		t.Errorf("sender = %s, want %s", f.Sender, txID)
	}
}

func TestFrameFlagsAreAuthenticated(t *testing.T) {
	tx, rx, _, _ := newCiphers(t)
	pkt, _ := tx.Seal(KindData, FlagRelayed, []byte("x"))
	pkt[3] = 0 // strip the flag
	if _, err := rx.Open(pkt); !errors.Is(err, ErrBadFrame) {
		t.Fatalf("header flag tampering went undetected: %v", err)
	}
}

func TestFrameReplayRejected(t *testing.T) {
	tx, rx, _, _ := newCiphers(t)
	pkt, err := tx.Seal(KindData, 0, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rx.Open(pkt); err != nil {
		t.Fatal(err)
	}
	if _, err := rx.Open(pkt); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate frame not rejected as replay: %v", err)
	}
	if rx.Replays() != 1 {
		t.Fatalf("replay counter = %d, want 1", rx.Replays())
	}
}

// TestFrameOutOfOrderAccepted covers the reorder window: real UDP reorders, and
// a strict next-expected counter would stall the tunnel.
func TestFrameOutOfOrderAccepted(t *testing.T) {
	tx, rx, _, _ := newCiphers(t)
	pkts := make([][]byte, 10)
	for i := range pkts {
		p, err := tx.Seal(KindData, 0, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		pkts[i] = p
	}
	for _, i := range []int{9, 8, 7, 6, 5, 4, 3, 2, 1, 0} {
		if _, err := rx.Open(pkts[i]); err != nil {
			t.Fatalf("frame %d rejected: %v", i, err)
		}
	}
}

// TestFrameTooOldRejected checks the window boundary: outside it, a frame is
// indistinguishable from a replay and must be dropped.
func TestFrameTooOldRejected(t *testing.T) {
	tx, rx, _, _ := newCiphers(t)
	var first []byte
	for i := 0; i < replayWindow+5; i++ {
		p, err := tx.Seal(KindData, 0, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = p
		}
		if _, err := rx.Open(p); err != nil {
			t.Fatalf("frame %d unexpectedly failed: %v", i, err)
		}
	}
	if _, err := rx.Open(first); err == nil {
		t.Fatal("frame outside the replay window was accepted")
	}
}

func TestFrameTamperingDetected(t *testing.T) {
	tx, rx, _, _ := newCiphers(t)
	pkt, _ := tx.Seal(KindData, 0, []byte("sensitive"))
	pkt[len(pkt)-1] ^= 0xff
	if _, err := rx.Open(pkt); !errors.Is(err, ErrBadFrame) {
		t.Fatalf("tampered frame accepted: %v", err)
	}
}

// TestSenderMustMatchCipher guards the room-wide replay hole: if one cipher
// accepted another peer's sender id, sequence counters would leak across
// sessions and replays would become possible.
func TestSenderMustMatchCipher(t *testing.T) {
	tx, rx, _, _ := newCiphers(t)
	pkt, _ := tx.Seal(KindData, 0, []byte("x"))
	pkt[4] ^= 0x01
	if _, err := rx.Open(pkt); !errors.Is(err, ErrBadFrame) {
		t.Fatalf("mismatched sender accepted: %v", err)
	}
}

func TestCipherRefusesSelf(t *testing.T) {
	p := newPair(t)
	init, _ := p.handshake(t, []byte("psk"))
	if _, err := NewCipher(init, init.PeerID); err == nil {
		t.Fatal("accepted a cipher addressed to ourselves")
	}
}

func TestParseHeaderRejectsForeignTraffic(t *testing.T) {
	if _, err := ParseHeader([]byte("not a tunp2p packet at all!!")); err == nil {
		t.Fatal("non-tunp2p packet parsed without error")
	}
	if _, err := ParseHeader(make([]byte, 4)); err == nil {
		t.Fatal("short packet parsed without error")
	}
	pkt := make([]byte, HeaderLen)
	pkt[0], pkt[1], pkt[2] = Magic, 99, byte(KindData)
	if _, err := ParseHeader(pkt); err == nil {
		t.Fatal("unsupported version accepted")
	}
}

func TestPunchProbeIsRecognisableWithoutKeys(t *testing.T) {
	var token [PunchTokenLen]byte
	pkt := EncodePunch(ShortID{1, 2, 3, 4, 5, 6, 7, 8}, token)
	h, err := ParseHeader(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if h.Kind != KindPunch || h.HasSeq {
		t.Fatalf("punch probe framed wrongly: %+v", h)
	}
}

func TestECDHRejectsSmallOrderPoint(t *testing.T) {
	kp, err := NewKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// The all-zero X25519 public key yields a constant shared secret, which is
	// how an attacker probes for bits of a static private key.
	if _, err := kp.ECDH(make([]byte, 32)); err == nil {
		t.Fatal("degenerate ECDH result accepted")
	}
}

func TestKeypairRestoreIsStable(t *testing.T) {
	kp, err := NewKeypair()
	if err != nil {
		t.Fatal(err)
	}
	seed := kp.PrivateSeed()
	restored, err := KeypairFromPrivate(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored.Public, kp.Public) || restored.ID != kp.ID {
		t.Error("restored keypair differs from the original")
	}
	if _, err := KeypairFromPrivate(make([]byte, 31)); err == nil {
		t.Error("accepted a short private key seed")
	}
}

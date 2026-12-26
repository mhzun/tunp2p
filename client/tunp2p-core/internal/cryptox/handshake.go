package cryptox

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// ProtocolName is the handshake label. Bump it whenever any handshake
// parameter changes so mixed builds fail loudly instead of deriving junk keys.
const ProtocolName = "TunP2P-TPMX1-sha256-chachapoly1305"

const hashSize = sha256.Size

// SessionParams is everything both peers must agree on before the handshake.
//
// TheirStatic, TheirVirtualIP and RoomID come from the signalling server. PSK
// comes from the room password and is what makes the handshake survive a
// signalling server that substitutes public keys.
type SessionParams struct {
	OurStatic   *Keypair
	TheirStatic []byte

	RoomID   string
	RoomCode string

	OurVirtualIP   netip.Addr
	TheirVirtualIP netip.Addr
	OurSessionID   string
	TheirSessionID string
	OurName        string

	// PSK is the room password. Empty means peer identity rests entirely on
	// the signalling server; Session.BoundPSK reports that so callers can show
	// it as unverified.
	PSK []byte
}

// Session is a completed handshake: the two directional transport keys.
type Session struct {
	TxKey    []byte
	RxKey    []byte
	TxSeq    uint64
	RxSeq    uint64
	PeerID   ShortID
	PeerName string
	BoundPSK bool
}

// chain carries the handshake's running transcript. Both halves are the same
// state machine at different message numbers, so each embeds this instead of
// repeating the bookkeeping.
type chain struct {
	ck []byte
	h  []byte
}

// mixInto folds ikm into the chaining key and returns the derived output key.
func (c *chain) mixInto(ikm []byte) []byte {
	next, out := c.mixedWith(ikm)
	*c = next
	return out
}

// mixedWith is mixInto without committing the result.
func (c chain) mixedWith(ikm []byte) (chain, []byte) {
	prk := hkdf.Extract(sha256.New, ikm, c.ck)
	return chain{ck: prk, h: c.h}, readExpand(prk, "")
}

// absorb extends the transcript hash with newly agreed-on material.
func (c *chain) absorb(parts ...[]byte) {
	*c = c.absorbedBy(parts...)
}

// absorbedBy is absorb without committing the result.
func (c chain) absorbedBy(parts ...[]byte) chain {
	hasher := sha256.New()
	hasher.Write(c.h)
	for _, p := range parts {
		hasher.Write(p)
	}
	return chain{ck: c.ck, h: hasher.Sum(nil)}
}

// lessBytes orders public keys canonically so both ends derive an identical
// transcript regardless of which peer initiated.
func lessBytes(a, b []byte) bool {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// weInitiate reports whether our static key sorts first, which decides who
// sends handshake message 1. A simultaneous open therefore converges instead
// of both peers waiting on the other.
func weInitiate(ours, theirs []byte) bool { return lessBytes(ours, theirs) }

// WeSendFirst reports whether the holder of ours authors handshake message 1
// against theirs.
//
// The peer manager needs this before it builds a session: both sides compute
// the same answer from the same two public keys, so a simultaneous open picks
// one initiator instead of both peers waiting for the other to start.
func WeSendFirst(ours, theirs []byte) bool { return weInitiate(ours, theirs) }

// Initiator drives the first half of the handshake.
//
// Whoever holds an Initiator *is* message 1's author, so the key direction is
// fixed: this side uses the A->B key to transmit. The peer manager decides which
// of two peers gets the Initiator by ordering their static keys, so a
// simultaneous open converges on one initiator instead of a deadlock.
type Initiator struct {
	chain
	p   SessionParams
	eph *Keypair

	// The initiator's own transmit start and the start it demands of the
	// responder, both chosen before message 1 is sent.
	myTx, yourTx uint64
}

// Responder drives the second half, and so uses the B->A key to transmit.
type Responder struct {
	chain
	p SessionParams
}

// NewInitiator starts a handshake toward the given peer static key.
func NewInitiator(p SessionParams) (*Initiator, error) {
	if p.OurStatic == nil {
		return nil, errors.New("cryptox: nil local keypair")
	}
	if err := ValidatePublicKey(p.TheirStatic); err != nil {
		return nil, err
	}
	eph, err := NewKeypair()
	if err != nil {
		return nil, err
	}
	tr, err := newChain(p)
	if err != nil {
		return nil, err
	}
	return &Initiator{chain: tr, p: p, eph: eph}, nil
}

// Start builds handshake message 1: our ephemeral key plus an encrypted hello.
func (in *Initiator) Start() ([]byte, error) {
	es, err := in.eph.ECDH(in.p.TheirStatic)
	if err != nil {
		return nil, fmt.Errorf("cryptox: initiator es: %w", err)
	}
	in.myTx, in.yourTx, err = freshStarts()
	if err != nil {
		return nil, err
	}
	k1 := in.mixInto(es)
	in.absorb(in.eph.Public)

	hello, err := buildHello('A', in.p, in.myTx, in.yourTx)
	if err != nil {
		return nil, err
	}
	sealed, err := sealWith(k1, 0, hello, in.h)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 32+len(sealed))
	out = append(out, in.eph.Public...)
	out = append(out, sealed...)
	return out, nil
}

// Finish consumes handshake message 2 and returns the transport keys.
func (in *Initiator) Finish(msg2 []byte) (*Session, error) {
	if len(msg2) < 32 {
		return nil, errors.New("cryptox: handshake2 too short")
	}
	theirEph := msg2[:32]
	if err := ValidatePublicKey(theirEph); err != nil {
		return nil, err
	}
	ee, err := in.eph.ECDH(theirEph)
	if err != nil {
		return nil, fmt.Errorf("cryptox: initiator ee: %w", err)
	}
	se, err := in.p.OurStatic.ECDH(theirEph)
	if err != nil {
		return nil, fmt.Errorf("cryptox: initiator se: %w", err)
	}
	// The transcript advances only once the reply verifies. A message 2 that
	// fails authentication is either stale or forged, and committing the mix
	// would make the genuine reply unverifiable, turning one bad packet into a
	// handshake that can never complete.
	next, k2 := in.mixedWith(concat(ee, se))
	next = next.absorbedBy(theirEph)

	payload, err := openWith(k2, 0, msg2[32:], next.h)
	if err != nil {
		return nil, fmt.Errorf("cryptox: handshake2 auth failed: %w", err)
	}
	hello, err := parseHello(payload, 'B', in.p.TheirStatic, in.p.TheirVirtualIP)
	if err != nil {
		return nil, err
	}
	// The responder must have adopted the transmit number we demanded; a peer
	// that ignored it would leave both directions permanently out of step.
	if hello.myTxStart != in.yourTx {
		return nil, errors.New("cryptox: responder did not adopt our requested start sequence")
	}
	in.chain = next
	// We transmit where we chose, and listen from where the responder declared.
	return deriveSession(in.p, next.ck, true, hello, in.myTx, hello.myTxStart), nil
}

// NewResponder prepares to accept a handshake message 1.
func NewResponder(p SessionParams) (*Responder, error) {
	if p.OurStatic == nil {
		return nil, errors.New("cryptox: nil local keypair")
	}
	if err := ValidatePublicKey(p.TheirStatic); err != nil {
		return nil, err
	}
	tr, err := newChain(p)
	if err != nil {
		return nil, err
	}
	return &Responder{chain: tr, p: p}, nil
}

// Handle verifies message 1 and produces the reply, completing the session.
//
// The responder keeps nothing between the two halves, so a peer that restarts
// the handshake costs only two ECDH operations; the caller rate-limits instead.
func (r *Responder) Handle(msg1 []byte) (msg2 []byte, sess *Session, err error) {
	if len(msg1) < 32 {
		return nil, nil, errors.New("cryptox: handshake1 too short")
	}
	theirEph := msg1[:32]
	if err := ValidatePublicKey(theirEph); err != nil {
		return nil, nil, err
	}
	es, err := r.p.OurStatic.ECDH(theirEph)
	if err != nil {
		return nil, nil, fmt.Errorf("cryptox: responder es: %w", err)
	}
	k1 := r.mixInto(es)
	r.absorb(theirEph)

	payload, err := openWith(k1, 0, msg1[32:], r.h)
	if err != nil {
		return nil, nil, fmt.Errorf("cryptox: handshake1 auth failed: %w", err)
	}
	hello, err := parseHello(payload, 'A', r.p.TheirStatic, r.p.TheirVirtualIP)
	if err != nil {
		return nil, nil, err
	}

	eph, err := NewKeypair()
	if err != nil {
		return nil, nil, err
	}
	ee, err := eph.ECDH(theirEph)
	if err != nil {
		return nil, nil, fmt.Errorf("cryptox: responder ee: %w", err)
	}
	se, err := eph.ECDH(r.p.TheirStatic)
	if err != nil {
		return nil, nil, fmt.Errorf("cryptox: responder se: %w", err)
	}
	k2 := r.mixInto(concat(ee, se))
	r.absorb(eph.Public)

	// The initiator chose both numbers before it spoke, so our transmit start
	// is its demand and our listen start is what it declared for itself.
	out, err := buildHello('B', r.p, hello.yourTxStart, hello.myTxStart)
	if err != nil {
		return nil, nil, err
	}
	sealed, err := sealWith(k2, 0, out, r.h)
	if err != nil {
		return nil, nil, err
	}
	reply := make([]byte, 0, 32+len(sealed))
	reply = append(reply, eph.Public...)
	reply = append(reply, sealed...)

	return reply, deriveSession(r.p, r.ck, false, hello, hello.yourTxStart, hello.myTxStart), nil
}

// deriveSession splits the final chaining key into directional transport keys.
//
// peer supplies the identity both sides recorded in their authenticated hellos;
// txSeq and rxSeq are computed by each caller because the initiator picks its
// own numbering while the responder has to adopt the initiator's demand.
func deriveSession(p SessionParams, ck []byte, weSentFirst bool, peer *hello, txSeq, rxSeq uint64) *Session {
	abKey := expandKey(ck, "tunp2p-initiator-to-responder")
	baKey := expandKey(ck, "tunp2p-responder-to-initiator")

	s := &Session{
		PeerID:   ShortID(peer.shortID),
		PeerName: peer.name,
		BoundPSK: len(p.PSK) > 0,
		TxSeq:    txSeq,
		RxSeq:    rxSeq,
	}
	if weSentFirst {
		s.TxKey, s.RxKey = abKey, baKey
	} else {
		s.TxKey, s.RxKey = baKey, abKey
	}
	return s
}

// hello is the encrypted identity carried in both handshake messages.
//
// The two sequence fields are what makes transport numbering agree. Each side
// declares where it will start (myTxStart) and demands where the other must
// start (yourTxStart). The initiator picks both freely because it speaks first;
// the responder has no choice but to adopt the initiator's demand for its own
// transmit number, which is what keeps a simultaneous open from colliding.
type hello struct {
	role        byte
	shortID     [8]byte
	ip          [16]byte
	staticPub   []byte
	myTxStart   uint64
	yourTxStart uint64
	name        string
}

// freshStarts picks the two random sequence offsets.
//
// They are masked to 31 bits because the receive side computes "one below the
// first expected sequence": a start that could be 0 would let that subtraction
// wrap to 2^64-1 and reject every frame from that peer forever.
func freshStarts() (myTx, yourTx uint64, err error) {
	var seed [16]byte
	if _, err = io.ReadFull(rand.Reader, seed[:]); err != nil {
		return 0, 0, fmt.Errorf("cryptox: hello seed: %w", err)
	}
	return binary.LittleEndian.Uint64(seed[:8]) & 0x7fffffff,
		binary.LittleEndian.Uint64(seed[8:]) & 0x7fffffff,
		nil
}

// buildHello serialises the encrypted handshake identity.
func buildHello(role byte, p SessionParams, myTx, yourTx uint64) ([]byte, error) {
	if role != 'A' && role != 'B' {
		return nil, fmt.Errorf("cryptox: bad handshake role %q", role)
	}

	buf := make([]byte, 0, 1+8+16+32+8+8+2+len(p.OurName))
	buf = append(buf, role)
	buf = append(buf, p.OurStatic.ID[:]...)
	ip := p.OurVirtualIP.As16()
	buf = append(buf, ip[:]...)
	buf = append(buf, p.OurStatic.Public...)
	buf = binary.LittleEndian.AppendUint64(buf, myTx)
	buf = binary.LittleEndian.AppendUint64(buf, yourTx)

	name := []byte(p.OurName)
	if len(name) > 255 {
		name = name[:255]
	}
	buf = append(buf, byte(len(name)))
	buf = append(buf, name...)
	return buf, nil
}

// parseHello decodes the identity and checks it against what signalling told us
// about this peer. Every mismatch is a hard failure: a peer that disagrees with
// its room record is either misconfigured or under attack.
func parseHello(b []byte, wantRole byte, expectStatic []byte, expectIP netip.Addr) (*hello, error) {
	const minLen = 1 + 8 + 16 + 32 + 8 + 8
	if len(b) < minLen {
		return nil, errors.New("cryptox: hello too short")
	}
	if b[0] != wantRole {
		return nil, fmt.Errorf("cryptox: handshake role mismatch: got %q want %q", b[0], wantRole)
	}
	h := &hello{role: b[0]}
	pos := 1

	copy(h.shortID[:], b[pos:pos+8])
	pos += 8
	copy(h.ip[:], b[pos:pos+16])
	pos += 16
	h.staticPub = append([]byte(nil), b[pos:pos+32]...)
	pos += 32
	h.myTxStart = getU64(b[pos : pos+8])
	pos += 8
	h.yourTxStart = getU64(b[pos : pos+8])
	pos += 8

	if pos >= len(b) {
		return nil, errors.New("cryptox: hello missing name")
	}
	nl := int(b[pos])
	pos++
	if pos+nl > len(b) {
		return nil, errors.New("cryptox: hello name truncated")
	}
	h.name = string(b[pos : pos+nl])

	if !bytesEqual(h.staticPub, expectStatic) {
		return nil, errors.New("cryptox: peer static key does not match signalling record")
	}
	if expectIP.IsValid() {
		got, ok := netip.AddrFromSlice(h.ip[:])
		if !ok || got.Unmap() != expectIP.Unmap() {
			return nil, fmt.Errorf("cryptox: peer virtual IP %s does not match assigned %s", got, expectIP)
		}
	}
	return h, nil
}

// newChain folds out-of-band identity material into h0 and seeds the chaining
// key from it.
func newChain(p SessionParams) (chain, error) {
	if p.OurStatic == nil || len(p.TheirStatic) != 32 {
		return chain{}, errors.New("cryptox: incomplete handshake parameters")
	}
	// Sort the two static keys so h0 is identical on both ends no matter which
	// peer initiated.
	a, b := p.OurStatic.Public, p.TheirStatic
	if !lessBytes(a, b) {
		a, b = b, a
	}
	var pskHash []byte
	if len(p.PSK) > 0 {
		sum := sha256.Sum256(concat([]byte("tunp2p-psk|"+p.RoomID+"|"), p.PSK))
		pskHash = sum[:]
	}

	h := lengthPrefixed(ProtocolName, p.RoomID, p.RoomCode)
	h = appendLen(h, a)
	h = appendLen(h, b)
	h = appendLen(h, pskHash)
	sum := sha256.Sum256(h)

	// Noise initialises the chaining key to the transcript hash; we keep that.
	ck := make([]byte, sha256.Size)
	copy(ck, sum[:])
	return chain{ck: ck, h: sum[:]}, nil
}

func expandKey(ck []byte, info string) []byte { return readExpand(ck, info) }

// readExpand pulls one hash-sized block out of HKDF-Expand. An error here would
// mean a short chaining key, which every caller in this package controls, so it
// is treated as a programming bug rather than a runtime condition.
func readExpand(prk []byte, info string) []byte {
	out := make([]byte, hashSize)
	if _, err := hkdf.Expand(sha256.New, prk, []byte(info)).Read(out); err != nil {
		panic(fmt.Sprintf("cryptox: hkdf expand: %v", err))
	}
	return out
}

func sealWith(key []byte, seq uint64, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonceFor(seq), plaintext, aad), nil
}

func openWith(key []byte, seq uint64, ciphertext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonceFor(seq), ciphertext, aad)
}

// nonceFor builds the 12-byte ChaCha20-Poly1305 nonce: four zero bytes then the
// sequence number little-endian.
func nonceFor(seq uint64) []byte {
	n := make([]byte, 12)
	binary.LittleEndian.PutUint64(n[4:], seq)
	return n
}

func lengthPrefixed(parts ...string) []byte {
	out := make([]byte, 0, 64)
	for _, s := range parts {
		out = binary.BigEndian.AppendUint16(out, uint16(len(s)))
		out = append(out, s...)
	}
	return out
}

func appendLen(dst, src []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(src)))
	return append(dst, src...)
}

func concat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func bytesEqual(a, b []byte) bool { return hmac.Equal(a, b) }

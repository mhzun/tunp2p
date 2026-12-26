package cryptox

import (
	"crypto/cipher"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

// Wire constants for the UDP data plane.
const (
	// Magic is the first byte of every TunP2P packet, so the demultiplexer can
	// tell our traffic apart from anything else sharing the port.
	Magic byte = 'T'
	// Version is the only frame format this build speaks.
	Version byte = 1

	// HandshakeHeaderLen covers magic, version, kind, flags and the sender id.
	// Handshake messages carry no sequence number: their AEAD nonce is fixed by
	// the transcript instead.
	HandshakeHeaderLen = 12
	// HeaderLen is the transport header: the handshake header plus a sequence
	// number, which doubles as the AEAD nonce.
	HeaderLen = 20

	// MaxBody bounds a decrypted payload to keep a hostile peer from steering
	// us into huge allocations.
	MaxBody = 64 << 10

	// replayWindow is the number of recent sequence numbers remembered per
	// direction. At the data-plane's packet rates 64 is far more than any
	// plausible reordering depth.
	replayWindow = 64
)

// Kind identifies what a payload holds.
type Kind byte

const (
	KindNone Kind = 0
	// KindHandshake1 is the initiator's ephemeral key and encrypted hello.
	KindHandshake1 Kind = 1
	// KindHandshake2 is the responder's reply, completing key establishment.
	KindHandshake2 Kind = 2
	// KindHeartbeat is a liveness ping; the plaintext body is the timestamp.
	KindHeartbeat Kind = 3
	// KindPunch is a hole-punching probe: unauthenticated, contents ignored.
	// Its only job is to make our NAT open toward the peer.
	KindPunch Kind = 4
	// KindData carries one IP packet destined for the virtual interface.
	KindData Kind = 5
	// KindBroadcast is an IP packet replayed to every member, used for the
	// ARP-like discovery and NetBIOS traffic that applications still expect.
	KindBroadcast Kind = 6
	// KindRelay wraps a frame for a peer we could not reach directly, sent
	// through a mutually reachable member.
	KindRelay Kind = 7
	// KindGoodbye is a graceful shutdown notice.
	KindGoodbye Kind = 8
)

func (k Kind) String() string {
	switch k {
	case KindHandshake1:
		return "handshake1"
	case KindHandshake2:
		return "handshake2"
	case KindHeartbeat:
		return "heartbeat"
	case KindPunch:
		return "punch"
	case KindData:
		return "data"
	case KindBroadcast:
		return "broadcast"
	case KindRelay:
		return "relay"
	case KindGoodbye:
		return "goodbye"
	}
	return "none"
}

// Frame flags.
const (
	// FlagRelayed marks a frame that arrived through another member, so
	// quality statistics can discount the extra hop.
	FlagRelayed byte = 1 << 0
	// FlagFragment sets off a multi-part payload.
	FlagFragment byte = 1 << 1
	// FlagLastFragment closes a fragmented payload.
	FlagLastFragment byte = 1 << 2
)

// ErrReplay is returned for a frame whose sequence number was already seen.
var ErrReplay = errors.New("cryptox: replayed frame")

// ErrBadFrame reports a malformed or unauthenticated packet.
var ErrBadFrame = errors.New("cryptox: malformed frame")

// Header is the parsed, unauthenticated prefix of a packet.
type Header struct {
	Version byte
	Kind    Kind
	Flags   byte
	Sender  ShortID
	Seq     uint64
	// HasSeq is false for handshake envelopes, which have no sequence field.
	HasSeq bool
}

// ParseHeader reads a header without touching the payload.
func ParseHeader(pkt []byte) (Header, error) {
	if len(pkt) < HandshakeHeaderLen {
		return Header{}, fmt.Errorf("%w: short packet (%d bytes)", ErrBadFrame, len(pkt))
	}
	if pkt[0] != Magic {
		return Header{}, fmt.Errorf("%w: bad magic 0x%02x", ErrBadFrame, pkt[0])
	}
	h := Header{Version: pkt[1], Kind: Kind(pkt[2]), Flags: pkt[3]}
	if h.Version != Version {
		return h, fmt.Errorf("%w: unsupported version %d", ErrBadFrame, h.Version)
	}
	copy(h.Sender[:], pkt[4:12])
	switch h.Kind {
	case KindHandshake1, KindHandshake2, KindPunch:
		// These travel before any key exists, so they use the short envelope
		// and carry no sequence number.
		return h, nil
	default:
		if len(pkt) < HeaderLen {
			return h, fmt.Errorf("%w: short transport frame (%d bytes)", ErrBadFrame, len(pkt))
		}
		h.Seq = getU64(pkt[12:20])
		h.HasSeq = true
		return h, nil
	}
}

// EncodeHandshake wraps a handshake message in its envelope.
func EncodeHandshake(kind Kind, sender ShortID, body []byte) []byte {
	pkt := make([]byte, HandshakeHeaderLen+len(body))
	pkt[0], pkt[1], pkt[2], pkt[3] = Magic, Version, byte(kind), 0
	copy(pkt[4:12], sender[:])
	copy(pkt[HandshakeHeaderLen:], body)
	return pkt
}

// HandshakeBody returns the payload of a handshake envelope: the sender's
// ephemeral key followed by the sealed hello. That is the exact layout
// Responder.Handle and Initiator.Finish take, so callers pass this through
// verbatim instead of cutting the ephemeral key off the front of it.
//
// The header must already have been parsed by ParseHeader.
func HandshakeBody(pkt []byte) ([]byte, error) {
	// The minimum body is an ephemeral key plus a ciphertext that is nothing
	// but a Poly1305 tag; anything shorter cannot be a handshake at all.
	const minBody = 32 + chacha20poly1305.Overhead
	if len(pkt) < HandshakeHeaderLen+minBody {
		return nil, fmt.Errorf("%w: handshake too short", ErrBadFrame)
	}
	return pkt[HandshakeHeaderLen:], nil
}

// PunchTokenLen is the size of the correlation nonce in a punch probe.
const PunchTokenLen = 8

// EncodePunch builds an unauthenticated hole-punching probe.
//
// The probe's contents are irrelevant to the peer; its whole purpose is to make
// our NAT bind an outbound mapping toward the peer's observed endpoint so the
// real handshake that follows is accepted inbound. The token lets the receiver
// correlate which punch attempt it is answering.
func EncodePunch(sender ShortID, token [PunchTokenLen]byte) []byte {
	return EncodeHandshake(KindPunch, sender, token[:])
}

// Cipher is one peer's transport keys, with send and receive state.
//
// It is safe for concurrent use: the UDP read loop and the TUN writer seal and
// open at the same time, so the sequence counter and replay window are guarded.
type Cipher struct {
	mu    sync.Mutex
	tx    cipher.AEAD
	rx    cipher.AEAD
	txSeq uint64
	rxSeq uint64
	rxWin uint64

	// local is our own short id, written into the header so the peer can find
	// the matching key; peer is whose key this cipher holds.
	local ShortID
	peer  ShortID

	// replays counts rejected duplicates, surfaced in quality statistics.
	replays  uint64
	boundPSK bool
}

// NewCipher builds the transport cipher for a completed handshake.
func NewCipher(s *Session, ourID ShortID) (*Cipher, error) {
	if len(s.TxKey) != KeySize || len(s.RxKey) != KeySize {
		return nil, errors.New("cryptox: session keys must be 32 bytes")
	}
	if s.PeerID == ourID {
		return nil, errors.New("cryptox: cannot build a cipher to ourselves")
	}
	tx, err := chacha20poly1305.New(s.TxKey)
	if err != nil {
		return nil, err
	}
	rx, err := chacha20poly1305.New(s.RxKey)
	if err != nil {
		return nil, err
	}
	// rxSeq tracks the highest sequence accepted, so it starts one below the
	// first frame we expect. The declared start is a 31-bit random value that
	// can legitimately be 0, and wrapping it to 2^64-1 would reject every
	// frame from that peer forever, so that one case is handled explicitly.
	rxSeq := s.RxSeq
	if s.RxSeq > 0 {
		rxSeq--
	}
	return &Cipher{
		tx:       tx,
		rx:       rx,
		txSeq:    s.TxSeq,
		rxSeq:    rxSeq,
		local:    ourID,
		peer:     s.PeerID,
		boundPSK: s.BoundPSK,
	}, nil
}

// Peer reports whose key this cipher holds.
func (c *Cipher) Peer() ShortID { return c.peer }

// PSKBound reports whether the room password contributed to these keys.
func (c *Cipher) PSKBound() bool { return c.boundPSK }

// Seal encrypts and frames a transport payload.
func (c *Cipher) Seal(kind Kind, flags byte, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxBody {
		return nil, fmt.Errorf("cryptox: payload too large for one frame (%d bytes)", len(plaintext))
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	seq := c.txSeq
	c.txSeq++
	header := make([]byte, HeaderLen)
	header[0], header[1], header[2], header[3] = Magic, Version, byte(kind), flags
	copy(header[4:12], c.local[:])
	putU64(header[12:], seq)

	body := c.tx.Seal(nil, nonceFor(seq), plaintext, header)
	pkt := make([]byte, 0, HeaderLen+len(body))
	pkt = append(pkt, header...)
	pkt = append(pkt, body...)
	return pkt, nil
}

// Open verifies a frame, enforces replay protection and returns the payload.
//
// Frames from a different sender are refused rather than merely ignored: mixing
// peers' counters would open a replay hole across the whole room.
func (c *Cipher) Open(pkt []byte) (*Frame, error) {
	h, err := ParseHeader(pkt)
	if err != nil {
		return nil, err
	}
	if !h.HasSeq {
		return nil, fmt.Errorf("%w: handshake kinds must use the handshake API", ErrBadFrame)
	}
	return c.openTransport(h, pkt[:HeaderLen], pkt[HeaderLen:])
}

func (c *Cipher) openTransport(h Header, header, body []byte) (*Frame, error) {
	if len(body) < chacha20poly1305.Overhead {
		return nil, fmt.Errorf("%w: frame shorter than an auth tag", ErrBadFrame)
	}
	if h.Sender != c.peer {
		return nil, fmt.Errorf("%w: sender %s is not this peer %s", ErrBadFrame, h.Sender, c.peer)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// The header is the AEAD additional data, so kind, flags and sequence
	// number are all authenticated even though they travel in the clear.
	plaintext, err := c.rx.Open(nil, nonceFor(h.Seq), body, header)
	if err != nil {
		// Never distinguish a bad tag from a bad nonce: both mean "discard".
		return nil, fmt.Errorf("%w: authentication failed: %v", ErrBadFrame, err)
	}
	if !c.acceptSeq(h.Seq) {
		c.replays++
		return nil, ErrReplay
	}
	if len(plaintext) > MaxBody {
		return nil, fmt.Errorf("%w: decoded payload too large (%d bytes)", ErrBadFrame, len(plaintext))
	}
	return &Frame{Kind: h.Kind, Flags: h.Flags, Sender: h.Sender, Seq: h.Seq, Body: plaintext}, nil
}

// acceptSeq implements the sliding-window replay filter.
func (c *Cipher) acceptSeq(seq uint64) bool {
	if seq > c.rxSeq {
		shift := seq - c.rxSeq
		if shift >= replayWindow {
			c.rxWin = 0
		} else {
			c.rxWin <<= shift
		}
		c.rxSeq = seq
		c.rxWin |= 1
		return true
	}
	offset := c.rxSeq - seq
	if offset >= replayWindow {
		return false
	}
	bit := uint64(1) << offset
	if c.rxWin&bit != 0 {
		return false
	}
	c.rxWin |= bit
	return true
}

// Replays reports how many frames were dropped as duplicates.
func (c *Cipher) Replays() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.replays
}

// TxSeq reports the next sequence number to be used, for loss accounting.
func (c *Cipher) TxSeq() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.txSeq
}

// Frame is a decrypted transport payload.
type Frame struct {
	Kind   Kind
	Flags  byte
	Sender ShortID
	Seq    uint64
	Body   []byte
}

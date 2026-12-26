// Package cryptox implements TunP2P's data-plane confidentiality and integrity.
//
// Two primitives are layered here:
//
//   - handshake.go: TPMX1, an Noise_XK-derived handshake (X25519 + HKDF-SHA256)
//     that yields per-session, forward-secret keys from static identities the
//     signaling server distributed over its TLS channel.
//   - frame.go: the UDP wire codec and the AEAD cipher (ChaCha20-Poly1305) that
//     carries them, including the anti-replay window.
//
// Threat model note: the server is the trust anchor for identity binding. A
// malicious server could substitute public keys, so room and binding identifiers
// are folded into the handshake transcript hash; a peer that is not in the same
// room cannot complete the handshake even with injected keys.
package cryptox

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// KeySize is the ChaCha20-Poly1305 key length in bytes.
const KeySize = 32

// ShortID is a truncated peer identifier carried in every UDP header. It lets a
// receiver select the right key without a full public key on the wire.
type ShortID [8]byte

func (s ShortID) String() string { return hex.EncodeToString(s[:]) }

// Bytes returns the raw 8 bytes.
func (s ShortID) Bytes() []byte { return s[:] }

// ParseShortID decodes a hex string produced by ShortID.String.
func ParseShortID(s string) (ShortID, error) {
	var id ShortID
	b, err := hex.DecodeString(s)
	if err != nil {
		return id, fmt.Errorf("cryptox: bad short id: %w", err)
	}
	if len(b) != len(id) {
		return id, fmt.Errorf("cryptox: short id must be %d bytes, got %d", len(id), len(b))
	}
	copy(id[:], b)
	return id, nil
}

// Keypair is a node's long-lived X25519 identity.
type Keypair struct {
	priv *ecdh.PrivateKey
	// Public holds the 32-byte X25519 public key.
	Public []byte
	// ID is derived from the public key, so it is stable across restarts and
	// needs no separate persistence.
	ID ShortID
}

// NewKeypair generates a fresh identity.
func NewKeypair() (*Keypair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cryptox: generate key: %w", err)
	}
	return keypairFromPrivate(priv), nil
}

// KeypairFromPrivate restores a keypair from a stored 32-byte seed.
func KeypairFromPrivate(seed []byte) (*Keypair, error) {
	if len(seed) != 32 {
		return nil, fmt.Errorf("cryptox: private key must be 32 bytes, got %d", len(seed))
	}
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("cryptox: parse private key: %w", err)
	}
	return keypairFromPrivate(priv), nil
}

func keypairFromPrivate(priv *ecdh.PrivateKey) *Keypair {
	pub := priv.PublicKey().Bytes()
	kp := &Keypair{priv: priv, Public: make([]byte, len(pub))}
	copy(kp.Public, pub)
	kp.ID = idOf(pub)
	return kp
}

// IDFromPublic derives the short id a peer is addressed by: the same first
// eight bytes of SHA-256 over the public key that a local keypair uses.
//
// Validation happens first because any 32 bytes hash, and an id computed from
// a key that would be rejected later would route frames to a peer that can
// never answer them.
func IDFromPublic(pub []byte) (ShortID, error) {
	if err := ValidatePublicKey(pub); err != nil {
		return ShortID{}, err
	}
	return idOf(pub), nil
}

func idOf(pub []byte) ShortID {
	sum := sha256.Sum256(pub)
	var id ShortID
	copy(id[:], sum[:8])
	return id
}

// PrivateSeed returns the raw scalar for persistence. Zero it when done.
func (k *Keypair) PrivateSeed() []byte { return k.priv.Bytes() }

// ECDH performs X25519(prime, theirPub).
//
// The low-order-point check matters: X25519 outputs are malleable and a peer
// could send a public key of small order to learn bits of our static secret.
// Rejecting an all-zero shared secret covers the standard degenerate case.
func (k *Keypair) ECDH(theirPub []byte) ([]byte, error) {
	their, err := ecdh.X25519().NewPublicKey(theirPub)
	if err != nil {
		return nil, fmt.Errorf("cryptox: bad peer public key: %w", err)
	}
	shared, err := k.priv.ECDH(their)
	if err != nil {
		return nil, fmt.Errorf("cryptox: ecdh failed: %w", err)
	}
	if allZero(shared) {
		return nil, errors.New("cryptox: degenerate ECDH result (small-order point)")
	}
	return shared, nil
}

// ValidatePublicKey reports whether b is a usable X25519 public key.
func ValidatePublicKey(b []byte) error {
	if len(b) != 32 {
		return fmt.Errorf("cryptox: public key must be 32 bytes, got %d", len(b))
	}
	_, err := ecdh.X25519().NewPublicKey(b)
	return err
}

// PublicKeyFromHex decodes a hex-encoded X25519 public key.
func PublicKeyFromHex(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("cryptox: bad public key hex: %w", err)
	}
	if err := ValidatePublicKey(b); err != nil {
		return nil, err
	}
	return b, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// putU64 writes v little-endian, keeping the wire format stable across platforms.
func putU64(b []byte, v uint64) { binary.LittleEndian.PutUint64(b, v) }

func getU64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

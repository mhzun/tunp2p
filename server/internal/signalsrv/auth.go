package signalsrv

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Session tokens are the compact form from §3 of the protocol document:
// `v1.<base64url(json)>.<base64url(HMAC-SHA256 over the payload bytes)>`.
//
// It is not JWT and must not grow into it: the "alg" negotiation that makes JWT
// dangerous has no analogue here because the algorithm is fixed and the MAC is
// taken over the exact bytes that are compared, so there is nothing for a
// "none" variant to skip.
const (
	tokenVersion   = "v1"
	tokenSeparator = "."

	// DefaultTokenTTL is the 7 days the document specifies. A longer lifetime
	// would mean a stolen signal.json plus device id keeps working after the
	// user stops using the app.
	DefaultTokenTTL = 7 * 24 * time.Hour

	// maxTokenBytes bounds what one connection may spend on a token before any
	// decoding happens, so a hostile proxy cannot make the server allocate a
	// megabyte of base64 per handshake.
	maxTokenBytes = 2048
	// maxPayloadBytes bounds the decoded payload for the same reason.
	maxPayloadBytes = 512
)

// ErrTokenMalformed says the bytes are not a token this server could have made.
var ErrTokenMalformed = errors.New("signalsrv: malformed token")

// ErrTokenExpired says the token is well formed but older than its exp claim.
// The distinction matters only for the log line: both become auth_expired on the
// wire, and both make the client drop its stored token.
var ErrTokenExpired = errors.New("signalsrv: token expired")

// tokenPayload is the signed claim set. The field names are on the wire and are
// what §3 spells out; "did" is the device id the token is bound to.
type tokenPayload struct {
	Subject  string `json:"sub"`
	DeviceID string `json:"did"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// Claims is a verified token.
type Claims struct {
	MemberID  string
	DeviceID  string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// Token is a signed session token plus the expiry the client is told about.
type Token struct {
	Value     string
	ExpiresAt int64
}

// mac over payload is the second token segment. Signing the encoded payload
// bytes rather than the struct means a re-encode cannot change what is checked.
func mac(secret, payload []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(payload)
	return m.Sum(nil)
}

// SignToken issues a token for one member on one device.
func SignToken(secret []byte, memberID, deviceID string, ttl time.Duration) (Token, error) {
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	now := time.Now()
	raw, err := json.Marshal(tokenPayload{
		Subject:  memberID,
		DeviceID: deviceID,
		IssuedAt: now.Unix(),
		Expires:  now.Add(ttl).Unix(),
	})
	if err != nil {
		return Token{}, fmt.Errorf("signalsrv: encode token payload: %w", err)
	}
	seg := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(mac(secret, raw))
	return Token{Value: tokenVersion + tokenSeparator + seg + tokenSeparator + sig, ExpiresAt: now.Add(ttl).Unix()}, nil
}

// VerifyToken checks the signature, the clock and the device binding.
//
// A device_id mismatch is reported as malformed rather than a distinct code: the
// protocol has only auth_expired, and pretending a token stolen from another
// machine is merely "expired" is the same answer to the user and the safer one to
// an attacker probing for key material.
func VerifyToken(secret []byte, value, deviceID string) (*Claims, error) {
	if value == "" || len(value) > maxTokenBytes {
		return nil, ErrTokenMalformed
	}
	parts := strings.Split(value, tokenSeparator)
	if len(parts) != 3 || parts[0] != tokenVersion {
		return nil, ErrTokenMalformed
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(payload) == 0 || len(payload) > maxPayloadBytes {
		return nil, ErrTokenMalformed
	}
	want, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(want) == 0 {
		return nil, ErrTokenMalformed
	}
	// Constant time, and comparing the decoded MAC rather than the encoded one so
	// a differing encoding of the same bytes is still a single honest answer.
	if !hmac.Equal(want, mac(secret, payload)) {
		return nil, ErrTokenMalformed
	}

	var p tokenPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, ErrTokenMalformed
	}
	if p.Subject == "" || p.Expires <= p.IssuedAt {
		return nil, ErrTokenMalformed
	}
	now := time.Now()
	if now.Unix() >= p.Expires {
		return nil, fmt.Errorf("%w: %s", ErrTokenExpired, p.Subject)
	}
	if deviceID == "" || p.DeviceID != deviceID {
		return nil, ErrTokenMalformed
	}
	return &Claims{
		MemberID:  p.Subject,
		DeviceID:  p.DeviceID,
		IssuedAt:  time.Unix(p.IssuedAt, 0),
		ExpiresAt: time.Unix(p.Expires, 0),
	}, nil
}

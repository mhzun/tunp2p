package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/crypto/bcrypt"

	"tunp2p/server/internal/db"
)

var (
	ErrUserNotFound = errors.New("user not found")
	ErrUserExists   = errors.New("username already exists")
)

// User mirrors the users table.
type User struct {
	ID           int64
	Username     string
	PasswordHash string
	Role         string // owner | admin | user
	Banned       bool
	CreatedAt    time.Time
}

// Manager owns all user/session/token persistence and crypto helpers.
type Manager struct {
	d      *db.DB
	secret []byte
	tokens *TokenStore
}

func NewManager(d *db.DB, jwtSecret string) (*Manager, error) {
	ts, err := NewTokenStore(d, []byte(jwtSecret))
	if err != nil {
		return nil, err
	}
	return &Manager{d: d, secret: []byte(jwtSecret), tokens: ts}, nil
}

func (m *Manager) Tokens() *TokenStore { return m.tokens }

// HashPassword produces a bcrypt hash at cost 12.
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// VerifyPassword reports whether plaintext matches the stored hash.
func VerifyPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// randHex returns n random bytes hex-encoded (2n chars).
func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// NewSessionID mints an opaque session identifier.
func NewSessionID() string { return randHex(16) }

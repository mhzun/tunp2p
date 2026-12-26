package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"tunp2p/server/internal/db"
)

const (
	AccessTokenTTL  = 2 * time.Hour
	RefreshTokenTTL = 30 * 24 * time.Hour

	typeAccess  = "access"
	typeRefresh = "refresh"
	issuerName  = "tunp2p-signal"
)

var (
	ErrTokenInvalid = errors.New("token invalid")
	ErrTokenExpired = errors.New("token expired")
	ErrTokenRevoked = errors.New("token revoked")
)

// Claims is the JWT payload used for both access and refresh tokens.
type Claims struct {
	UserID    int64  `json:"uid"`
	Username  string `json:"uname"`
	Role      string `json:"role"`
	SessionID string `json:"sid"`
	Typ       string `json:"typ"`
	jwt.RegisteredClaims
}

// TokenStore signs and validates JWTs and maintains the revoked-jti blacklist
// (memory cache backed by token_blacklist for restarts).
type TokenStore struct {
	d      *db.DB
	secret []byte

	mu      sync.RWMutex
	revoked map[string]time.Time // jti -> token expiry
}

func NewTokenStore(d *db.DB, secret []byte) (*TokenStore, error) {
	ts := &TokenStore{d: d, secret: secret, revoked: make(map[string]time.Time)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := d.ExecContext(ctx, `DELETE FROM token_blacklist WHERE expires_at < ?`, time.Now().UTC()); err != nil {
		return nil, fmt.Errorf("prune blacklist: %w", err)
	}
	rows, err := d.QueryContext(ctx, `SELECT jti, expires_at FROM token_blacklist WHERE expires_at >= ?`, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var jti string
		var exp time.Time
		if err := rows.Scan(&jti, &exp); err != nil {
			return nil, err
		}
		ts.revoked[jti] = exp
	}
	return ts, rows.Err()
}

func (ts *TokenStore) sign(c *Claims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
	return t.SignedString(ts.secret)
}

// IssueTokenPair returns an access token (2h), a refresh token (30d) and the
// refresh jti so callers can persist it with the session.
func (ts *TokenStore) IssueTokenPair(u *User, sessionID string) (access, refresh, refreshJTI string, err error) {
	now := time.Now().UTC()
	refreshJTI = randHex(16)
	base := Claims{UserID: u.ID, Username: u.Username, Role: u.Role, SessionID: sessionID}

	acc := base
	acc.Typ = typeAccess
	acc.RegisteredClaims = jwt.RegisteredClaims{
		ID:        randHex(8),
		Issuer:    issuerName,
		Subject:   u.Username,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(AccessTokenTTL)),
	}

	ref := base
	ref.Typ = typeRefresh
	ref.RegisteredClaims = jwt.RegisteredClaims{
		ID:        refreshJTI,
		Issuer:    issuerName,
		Subject:   u.Username,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(RefreshTokenTTL)),
	}

	if access, err = ts.sign(&acc); err != nil {
		return "", "", "", err
	}
	if refresh, err = ts.sign(&ref); err != nil {
		return "", "", "", err
	}
	return access, refresh, refreshJTI, nil
}

func (ts *TokenStore) parse(tokenStr, wantTyp string) (*Claims, error) {
	claims := &Claims{}
	tok, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrTokenInvalid
		}
		return ts.secret, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, ErrTokenExpired
		}
		return nil, ErrTokenInvalid
	}
	if !tok.Valid || claims.Typ != wantTyp {
		return nil, ErrTokenInvalid
	}
	if ts.isRevoked(claims.ID) {
		return nil, ErrTokenRevoked
	}
	return claims, nil
}

// ParseAccessToken validates a Bearer/WS access token.
func (ts *TokenStore) ParseAccessToken(tokenStr string) (*Claims, error) {
	return ts.parse(tokenStr, typeAccess)
}

// ParseRefreshToken validates a refresh token prior to rotation.
func (ts *TokenStore) ParseRefreshToken(tokenStr string) (*Claims, error) {
	return ts.parse(tokenStr, typeRefresh)
}

// Blacklist marks a jti as revoked until its natural expiry.
func (ts *TokenStore) Blacklist(ctx context.Context, jti string, expiresAt time.Time) error {
	ts.mu.Lock()
	ts.revoked[jti] = expiresAt
	ts.mu.Unlock()
	now := time.Now().UTC()
	_, err := ts.d.ExecContext(ctx,
		`INSERT INTO token_blacklist (jti, expires_at, created_at) VALUES (?, ?, ?)
		 ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at)`,
		jti, expiresAt, now)
	return err
}

func (ts *TokenStore) isRevoked(jti string) bool {
	ts.mu.RLock()
	exp, ok := ts.revoked[jti]
	ts.mu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().UTC().After(exp) {
		ts.mu.Lock()
		delete(ts.revoked, jti)
		ts.mu.Unlock()
		return false
	}
	return true
}

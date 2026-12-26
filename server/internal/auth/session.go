package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Session describes one active login session (single-device enforcement).
type Session struct {
	SessionID  string
	UserID     int64
	RefreshJTI string
	IP         string
	UserAgent  string
	CreatedAt  time.Time
	LastSeenAt time.Time
}

// NewSession installs sessionID as the *only* session for the user,
// returning the identifiers it replaced so the hub can kick old connections.
func (m *Manager) NewSession(ctx context.Context, userID int64, sessionID, refreshJTI, ip, userAgent string) ([]string, error) {
	rows, err := m.d.QueryContext(ctx, `SELECT session_id FROM user_sessions WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	var replaced []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return nil, err
		}
		if s != sessionID {
			replaced = append(replaced, s)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if _, err := m.d.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ?`, userID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	_, err = m.d.ExecContext(ctx,
		`INSERT INTO user_sessions (user_id, session_id, refresh_jti, ip, user_agent, created_at, last_seen_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		userID, sessionID, refreshJTI, ip, userAgent, now, now)
	if err != nil {
		return nil, err
	}
	return replaced, nil
}

// RevokeSession removes one session; the matching refresh token is blacklisted by the caller.
func (m *Manager) RevokeSession(ctx context.Context, sessionID string) error {
	_, err := m.d.ExecContext(ctx, `DELETE FROM user_sessions WHERE session_id = ?`, sessionID)
	return err
}

// RevokeUserSessions drops every session of a user and returns their session ids.
func (m *Manager) RevokeUserSessions(ctx context.Context, userID int64) ([]string, error) {
	rows, err := m.d.QueryContext(ctx, `SELECT session_id, refresh_jti FROM user_sessions WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	var ids, jtis []string
	for rows.Next() {
		var id, jti string
		if err := rows.Scan(&id, &jti); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
		jtis = append(jtis, jti)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := m.d.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ?`, userID); err != nil {
		return nil, err
	}
	for _, jti := range jtis {
		exp := time.Now().UTC().Add(RefreshTokenTTL)
		if err := m.tokens.Blacklist(ctx, jti, exp); err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// SessionActive reports whether sessionID is still the user's live session (single device).
func (m *Manager) SessionActive(ctx context.Context, sessionID string) bool {
	var n int
	err := m.d.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sessions WHERE session_id = ?`, sessionID).Scan(&n)
	return err == nil && n > 0
}

// UpdateSessionRefresh stores the rotated refresh token jti for a session.
func (m *Manager) UpdateSessionRefresh(ctx context.Context, sessionID, newJTI string) error {
	_, err := m.d.ExecContext(ctx, `UPDATE user_sessions SET refresh_jti = ? WHERE session_id = ?`, newJTI, sessionID)
	return err
}

// TouchSession updates the last-seen timestamp for a live session.
func (m *Manager) TouchSession(ctx context.Context, sessionID string) {
	_, _ = m.d.ExecContext(ctx, `UPDATE user_sessions SET last_seen_at = ? WHERE session_id = ?`, time.Now().UTC(), sessionID)
}

// GetSessionByRefreshJTI resolves which session owns a refresh jti.
func (m *Manager) GetSessionByRefreshJTI(ctx context.Context, jti string) (*Session, error) {
	s := &Session{}
	err := m.d.QueryRowContext(ctx,
		`SELECT session_id, user_id, refresh_jti, ip, user_agent, created_at, last_seen_at
		 FROM user_sessions WHERE refresh_jti = ?`, jti).
		Scan(&s.SessionID, &s.UserID, &s.RefreshJTI, &s.IP, &s.UserAgent, &s.CreatedAt, &s.LastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (m *Manager) CountSessions(ctx context.Context) (int64, error) {
	var n int64
	err := m.d.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sessions`).Scan(&n)
	return n, err
}

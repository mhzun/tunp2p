package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// GetUserByUsername returns ErrUserNotFound when the account does not exist.
func (m *Manager) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	u := &User{}
	err := m.d.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, banned, created_at FROM users WHERE username = ?`,
		username).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Banned, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (m *Manager) GetUserByID(ctx context.Context, id int64) (*User, error) {
	u := &User{}
	err := m.d.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, banned, created_at FROM users WHERE id = ?`,
		id).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Banned, &u.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

// CreateUser inserts an account; passwordHash must already be bcrypt(12).
func (m *Manager) CreateUser(ctx context.Context, username, passwordHash, role string) (int64, error) {
	now := time.Now().UTC()
	res, err := m.d.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, role, banned, created_at, updated_at) VALUES (?, ?, ?, 0, ?, ?)`,
		username, passwordHash, role, now, now)
	if err != nil && strings.Contains(err.Error(), "Duplicate entry") {
		return 0, ErrUserExists
	}
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, nil
}

// UpdateUserDetails changes role and/or ban state.
func (m *Manager) SetUserRole(ctx context.Context, id int64, role string) error {
	_, err := m.d.ExecContext(ctx, `UPDATE users SET role = ?, updated_at = ? WHERE id = ?`, role, time.Now().UTC(), id)
	return err
}

func (m *Manager) SetUserBanned(ctx context.Context, id int64, banned bool) error {
	b := 0
	if banned {
		b = 1
	}
	_, err := m.d.ExecContext(ctx, `UPDATE users SET banned = ?, updated_at = ? WHERE id = ?`, b, time.Now().UTC(), id)
	return err
}

func (m *Manager) SetUserPassword(ctx context.Context, id int64, passwordHash string) error {
	_, err := m.d.ExecContext(ctx, `UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`, passwordHash, time.Now().UTC(), id)
	return err
}

// DeleteUser removes the account plus its sessions (callers should also revoke live tokens).
func (m *Manager) DeleteUser(ctx context.Context, id int64) error {
	if _, err := m.d.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ?`, id); err != nil {
		return err
	}
	_, err := m.d.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	return err
}

func (m *Manager) HasRole(ctx context.Context, role string) (bool, error) {
	var n int
	err := m.d.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ?`, role).Scan(&n)
	return n > 0, err
}

func (m *Manager) CountUsers(ctx context.Context) (int64, error) {
	var n int64
	err := m.d.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// ListUsers page; when q is non-empty filters by username substring.
func (m *Manager) ListUsers(ctx context.Context, q string, limit, offset int) ([]User, int64, error) {
	var total int64
	var err error
	if q != "" {
		err = m.d.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE username LIKE ?`, "%"+q+"%").Scan(&total)
	} else {
		err = m.d.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&total)
	}
	if err != nil {
		return nil, 0, err
	}
	query := `SELECT id, username, password_hash, role, banned, created_at FROM users`
	args := []any{}
	if q != "" {
		query += ` WHERE username LIKE ?`
		args = append(args, "%"+q+"%")
	}
	query += ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)

	rows, err := m.d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Banned, &u.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

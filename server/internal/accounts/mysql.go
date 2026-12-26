package accounts

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"tunp2p/server/internal/auth"
	"tunp2p/server/internal/db"
)

// MySQLStore is the production backend: accounts live in the same `users` table the
// admin console and the rest of the operator's tooling already read.
//
// Two things had to be added on top of that table, and both are the kind you cannot
// retrofit cleanly after the fact:
//
//   - MemberID is derived from the auto-increment key ("M-<id>") rather than the
//     username, because bans and retained room seats are keyed by it and must survive
//     an account being renamed.
//   - `nickname` and `member_bans` did not exist; the signalling protocol needs both.
type MySQLStore struct {
	d      *db.DB
	secret []byte

	mu     sync.Mutex
	cached []byte
}

// signingSecretKey is where the HMAC key for device-bound session tokens lives.
//
// It is generated on first start and kept in the database rather than in a flag: a
// restart must not invalidate every signed-in client, and an operator-edited config
// file is how a deployment ends up running with a weak or duplicated secret.
const signingSecretKey = "signaling_secret"

// NewMySQLStore prepares whatever the signalling protocol needs that the original
// schema did not have, then loads (or mints) the signing secret.
func NewMySQLStore(d *db.DB) (*MySQLStore, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if err := d.Migrate(ctx); err != nil {
		return nil, err
	}
	if err := d.EnsureColumn(ctx, "users", "nickname", "VARCHAR(64) NOT NULL DEFAULT ''"); err != nil {
		return nil, err
	}

	raw, err := d.GetConfig(ctx, signingSecretKey)
	if err != nil {
		return nil, fmt.Errorf("accounts: read signing secret: %w", err)
	}
	if raw == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("accounts: generate signing secret: %w", err)
		}
		raw = hex.EncodeToString(buf)
		if err := d.SetConfig(ctx, signingSecretKey, raw); err != nil {
			return nil, fmt.Errorf("accounts: store signing secret: %w", err)
		}
	}
	secret, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("accounts: signing secret in %s is not hex: %w", signingSecretKey, err)
	}
	return &MySQLStore{d: d, secret: secret}, nil
}

// SigningSecret is stable for the life of the database.
func (s *MySQLStore) SigningSecret() []byte { return s.secret }

func (s *MySQLStore) scanAccount(row interface{ Scan(...any) error }) (*Account, error) {
	a := &Account{}
	var nickname string
	var disabled bool
	var created time.Time
	if err := row.Scan(&a.Username, &a.MemberID, &nickname, &disabled, &created, &a.Role); err != nil {
		return nil, err
	}
	a.Nickname = nickname
	a.Disabled = disabled
	a.CreatedAt = created
	if a.Nickname == "" {
		a.Nickname = a.Username
	}
	if a.Role == "" {
		a.Role = RoleUser
	}
	return a, nil
}

// selectColumns is shared by every read so a missing nickname cannot sneak in one
// path and be present in another.
const selectColumns = `username, CONCAT('M-', id), COALESCE(NULLIF(nickname, ''), username), banned, created_at, role`

const fromUsers = ` FROM users`

func (s *MySQLStore) Authenticate(username, password, nickname string) (*Account, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var hash string
	var id int64
	var disabled bool
	err := s.d.QueryRowContext(ctx,
		`SELECT password_hash, id, banned FROM users WHERE username = ?`, username).Scan(&hash, &id, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		// 同一个错误串，别让探测者用“账号存在与否”的差异枚举账号
		return nil, ErrCredentials
	}
	if err != nil {
		return nil, fmt.Errorf("accounts: lookup: %w", err)
	}
	if !auth.VerifyPassword(hash, password) {
		return nil, ErrCredentials
	}
	if disabled {
		return nil, ErrDisabled
	}
	if strings.TrimSpace(nickname) != "" {
		if _, err := s.d.ExecContext(ctx,
			`UPDATE users SET nickname = ?, updated_at = ? WHERE id = ? AND nickname <> ?`,
			nickname, time.Now().UTC(), id, nickname); err != nil {
			return nil, fmt.Errorf("accounts: remember nickname: %w", err)
		}
	}
	return loadedOrUnknown(s.AccountOf(username))
}

func (s *MySQLStore) AccountOf(username string) (*Account, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	row := s.d.QueryRowContext(ctx, `SELECT `+selectColumns+fromUsers+` WHERE username = ?`, username)
	a, err := s.scanAccount(row)
	if err != nil {
		return nil, false
	}
	return a, true
}

func (s *MySQLStore) UsernameOf(memberID string) (*Account, bool) {
	id, ok := memberIDToKey(memberID)
	if !ok {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	row := s.d.QueryRowContext(ctx, `SELECT `+selectColumns+fromUsers+` WHERE id = ?`, id)
	a, err := s.scanAccount(row)
	if err != nil {
		return nil, false
	}
	return a, true
}

func (s *MySQLStore) List() ([]Account, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := s.d.QueryContext(ctx, `SELECT `+selectColumns+fromUsers+` ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Account{}
	for rows.Next() {
		a, err := s.scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *MySQLStore) Create(username, password, nickname string) (*Account, error) {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	now := time.Now().UTC()
	res, err := s.d.ExecContext(ctx,
		`INSERT INTO users (username, password_hash, role, banned, created_at, updated_at, nickname)
		 VALUES (?, ?, 'user', 0, ?, ?, ?)`, username, hash, now, now, nickname)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") {
			return nil, ErrExists
		}
		return nil, fmt.Errorf("accounts: create: %w", err)
	}
	if nickname == "" {
		id, _ := res.LastInsertId()
		if _, err := s.d.ExecContext(ctx, `UPDATE users SET nickname = ? WHERE id = ? AND nickname = ''`,
			username, id); err != nil {
			return nil, fmt.Errorf("accounts: default nickname: %w", err)
		}
	}
	return loadedOrUnknown(s.AccountOf(username))
}

func (s *MySQLStore) SetPassword(username, password string) error {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.d.ExecContext(ctx, `UPDATE users SET password_hash = ?, updated_at = ? WHERE username = ?`,
		hash, time.Now().UTC(), username)
	return affectedOrUnknown(res, err)
}

// Rename changes the login name and keeps the numeric key, so MemberID is untouched.
func (s *MySQLStore) Rename(username, next string) error {
	if username == next {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.d.ExecContext(ctx, `UPDATE users SET username = ?, updated_at = ? WHERE username = ?`,
		next, time.Now().UTC(), username)
	if err != nil {
		if strings.Contains(err.Error(), "Duplicate entry") {
			return ErrExists
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUnknown
	}
	// 昵称没被人特意改过时跟着名字走，否则改完名后台里还挂着旧称呼
	if _, err := s.d.ExecContext(ctx, `UPDATE users SET nickname = ? WHERE username = ? AND nickname = ?`,
		next, next, username); err != nil {
		return fmt.Errorf("accounts: follow rename in nickname: %w", err)
	}
	return nil
}

func (s *MySQLStore) SetNickname(username, nickname string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.d.ExecContext(ctx, `UPDATE users SET nickname = ?, updated_at = ? WHERE username = ?`,
		nickname, time.Now().UTC(), username)
	return err
}

func (s *MySQLStore) SetRole(username, role string) error {
	if !ValidRole(role) {
		return fmt.Errorf("accounts: 未知角色 %q", role)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.d.ExecContext(ctx, `UPDATE users SET role = ?, updated_at = ? WHERE username = ?`,
		role, time.Now().UTC(), username)
	return affectedOrUnknown(res, err)
}

func (s *MySQLStore) SetDisabled(username string, disabled bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.d.ExecContext(ctx, `UPDATE users SET banned = ?, updated_at = ? WHERE username = ?`,
		disabled, time.Now().UTC(), username)
	return affectedOrUnknown(res, err)
}

func (s *MySQLStore) Delete(username string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := s.d.ExecContext(ctx, `DELETE FROM users WHERE username = ?`, username)
	return affectedOrUnknown(res, err)
}

func (s *MySQLStore) Ban(ownerID, memberID, reason string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.d.ExecContext(ctx,
		`INSERT INTO member_bans (owner_member, member_id, reason, created_at)
		 VALUES (?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE reason = VALUES(reason), created_at = VALUES(created_at)`,
		ownerID, memberID, reason, time.Now().UTC())
	return err
}

func (s *MySQLStore) Unban(ownerID, memberID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.d.ExecContext(ctx, `DELETE FROM member_bans WHERE owner_member = ? AND member_id = ?`,
		ownerID, memberID)
	return err
}

func (s *MySQLStore) IsBanned(ownerID, memberID string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var one int
	err := s.d.QueryRowContext(ctx,
		`SELECT 1 FROM member_bans WHERE owner_member = ? AND member_id = ? LIMIT 1`, ownerID, memberID).Scan(&one)
	return err == nil
}

func affectedOrUnknown(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrUnknown
	}
	return nil
}

// loadedOrUnknown turns the two-value lookup into the error an interface method must return.
func loadedOrUnknown(a *Account, ok bool) (*Account, error) {
	if !ok {
		return nil, ErrUnknown
	}
	return a, nil
}

// memberIDToKey maps "M-1001" back to the users.id it was derived from.
func memberIDToKey(memberID string) (int64, bool) {
	if !strings.HasPrefix(memberID, "M-") {
		return 0, false
	}
	var id int64
	if _, err := fmt.Sscanf(memberID[2:], "%d", &id); err != nil {
		return 0, false
	}
	return id, id > 0
}

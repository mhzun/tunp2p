package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

// DB wraps a configured MySQL connection pool.
type DB struct {
	*sql.DB
}

// Open creates the pool with MaxOpen=50 / MaxIdle=10 / MaxLifetime=1h and verifies connectivity.
func Open(dsn string) (*DB, error) {
	sqlDB, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open mysql: %w", err)
	}
	sqlDB.SetMaxOpenConns(50)
	sqlDB.SetMaxIdleConns(10)
	sqlDB.SetConnMaxLifetime(time.Hour)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping mysql: %w", err)
	}
	return &DB{sqlDB}, nil
}

var schema = []string{
	`CREATE TABLE IF NOT EXISTS users (
		id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
		username VARCHAR(64) NOT NULL,
		password_hash VARCHAR(100) NOT NULL,
		role VARCHAR(16) NOT NULL DEFAULT 'user',
		banned TINYINT(1) NOT NULL DEFAULT 0,
		created_at DATETIME(3) NOT NULL,
		updated_at DATETIME(3) NOT NULL,
		UNIQUE KEY uniq_username (username),
		KEY idx_role (role)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

	`CREATE TABLE IF NOT EXISTS user_sessions (
		id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
		user_id BIGINT UNSIGNED NOT NULL,
		session_id VARCHAR(64) NOT NULL,
		refresh_jti VARCHAR(64) NOT NULL,
		ip VARCHAR(45) NOT NULL DEFAULT '',
		user_agent VARCHAR(255) NOT NULL DEFAULT '',
		created_at DATETIME(3) NOT NULL,
		last_seen_at DATETIME(3) NOT NULL,
		UNIQUE KEY uniq_session (session_id),
		KEY idx_user (user_id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

	`CREATE TABLE IF NOT EXISTS token_blacklist (
		id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
		jti VARCHAR(64) NOT NULL,
		expires_at DATETIME(3) NOT NULL,
		created_at DATETIME(3) NOT NULL,
		UNIQUE KEY uniq_jti (jti),
		KEY idx_expires (expires_at)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

	`CREATE TABLE IF NOT EXISTS ip_ban (
		id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
		ip VARCHAR(45) NOT NULL,
		banned_until DATETIME(3) NOT NULL,
		reason VARCHAR(125) NOT NULL DEFAULT '',
		created_at DATETIME(3) NOT NULL,
		KEY idx_ip (ip),
		KEY idx_until (banned_until)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

	`CREATE TABLE IF NOT EXISTS rooms (
		id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
		code VARCHAR(8) NOT NULL,
		name VARCHAR(128) NOT NULL DEFAULT '',
		owner_id BIGINT UNSIGNED NOT NULL,
		owner_name VARCHAR(64) NOT NULL DEFAULT '',
		created_at DATETIME(3) NOT NULL,
		UNIQUE KEY uniq_code (code),
		KEY idx_owner (owner_id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

	`CREATE TABLE IF NOT EXISTS room_members (
		id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
		room_id BIGINT UNSIGNED NOT NULL,
		user_id BIGINT UNSIGNED NOT NULL,
		username VARCHAR(64) NOT NULL,
		virtual_ip VARCHAR(15) NOT NULL,
		is_admin TINYINT(1) NOT NULL DEFAULT 0,
		joined_at DATETIME(3) NOT NULL,
		UNIQUE KEY uniq_room_user (room_id, user_id),
		KEY idx_room (room_id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

	`CREATE TABLE IF NOT EXISTS audit_log (
		id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
		actor_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
		actor_name VARCHAR(64) NOT NULL DEFAULT '',
		action VARCHAR(64) NOT NULL,
		target VARCHAR(128) NOT NULL DEFAULT '',
		detail VARCHAR(1024) NOT NULL DEFAULT '',
		ip VARCHAR(45) NOT NULL DEFAULT '',
		created_at DATETIME(3) NOT NULL,
		KEY idx_created (created_at),
		KEY idx_actor (actor_id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

	`CREATE TABLE IF NOT EXISTS app_config (
		cfg_key VARCHAR(64) NOT NULL PRIMARY KEY,
		cfg_value VARCHAR(255) NOT NULL,
		updated_at DATETIME(3) NOT NULL
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

	// v1 信令的永久拉黑：房主按成员 ID 记，跨房间生效。
	// 键用 VARCHAR 而不是复用 users.id，是因为封禁要能在账号改名之后仍然指得对人。
	`CREATE TABLE IF NOT EXISTS member_bans (
		owner_member VARCHAR(32) NOT NULL,
		member_id VARCHAR(32) NOT NULL,
		reason VARCHAR(125) NOT NULL DEFAULT '',
		created_at DATETIME(3) NOT NULL,
		PRIMARY KEY (owner_member, member_id)
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
}

// EnsureColumn adds a column when an older database predates it.
//
// The schema above only runs CREATE TABLE IF NOT EXISTS, so a column added to the
// definition later would silently never appear on an existing installation — which
// is exactly how `users.nickname` would break the roster after an upgrade.
func (d *DB) EnsureColumn(ctx context.Context, table, column, definition string) error {
	var found int
	err := d.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM information_schema.COLUMNS
		 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`,
		table, column).Scan(&found)
	if err != nil {
		return fmt.Errorf("inspect %s.%s: %w", table, column, err)
	}
	if found > 0 {
		return nil
	}
	if _, err := d.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition)); err != nil {
		return fmt.Errorf("add column %s.%s: %w", table, column, err)
	}
	return nil
}

// Migrate creates every table when missing.
func (d *DB) Migrate(ctx context.Context) error {
	for _, stmt := range schema {
		if _, err := d.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate: %w\nstatement: %s", err, stmt[:60])
		}
	}
	return nil
}

// GetConfig returns a persisted config value; sql.ErrNoRows surfaces as ("", nil).
func (d *DB) GetConfig(ctx context.Context, key string) (string, error) {
	var v string
	err := d.QueryRowContext(ctx, `SELECT cfg_value FROM app_config WHERE cfg_key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// SetConfig upserts a config value.
func (d *DB) SetConfig(ctx context.Context, key, value string) error {
	now := time.Now().UTC()
	_, err := d.ExecContext(ctx,
		`INSERT INTO app_config (cfg_key, cfg_value, updated_at) VALUES (?, ?, ?)
		 ON DUPLICATE KEY UPDATE cfg_value = VALUES(cfg_value), updated_at = VALUES(updated_at)`,
		key, value, now)
	return err
}

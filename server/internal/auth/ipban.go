package auth

import (
	"context"
	"fmt"
	"sync"
	"time"

	"tunp2p/server/internal/db"
)

const (
	failThreshold = 5
	banDuration   = 5 * time.Minute
)

// BanTracker implements login brute-force protection: failThreshold consecutive
// failures from one IP ban that IP for banDuration, persisted in ip_ban.
type BanTracker struct {
	d     *db.DB
	mu    sync.Mutex
	fails map[string]int // ip -> consecutive failures (memory only)
	bans  map[string]time.Time
}

func NewBanTracker(d *db.DB) (*BanTracker, error) {
	t := &BanTracker{d: d, fails: make(map[string]int), bans: make(map[string]time.Time)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	now := time.Now().UTC()
	if _, err := d.ExecContext(ctx, `DELETE FROM ip_ban WHERE banned_until < ?`, now); err != nil {
		return nil, fmt.Errorf("prune ip_ban: %w", err)
	}
	rows, err := d.QueryContext(ctx, `SELECT ip, banned_until FROM ip_ban WHERE banned_until >= ?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		var until time.Time
		if err := rows.Scan(&ip, &until); err != nil {
			return nil, err
		}
		t.bans[ip] = until
	}
	return t, rows.Err()
}

// IsBanned reports whether ip currently sits under an active ban.
func (t *BanTracker) IsBanned(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	until, ok := t.bans[ip]
	if !ok {
		return false
	}
	if time.Now().UTC().After(until) {
		delete(t.bans, ip)
		return false
	}
	return true
}

// RecordFailure increments the counter for ip and, at the threshold, writes an
// ip_ban row. It returns true when this failure triggered the ban.
func (t *BanTracker) RecordFailure(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fails[ip]++
	if t.fails[ip] < failThreshold {
		return false
	}
	until := time.Now().UTC().Add(banDuration)
	t.bans[ip] = until
	delete(t.fails, ip)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = t.d.ExecContext(ctx,
		`INSERT INTO ip_ban (ip, banned_until, reason, created_at) VALUES (?, ?, ?, ?)`,
		ip, until, fmt.Sprintf("%d consecutive login failures", failThreshold), time.Now().UTC())
	return true
}

// RecordSuccess clears the failure counter after a good login.
func (t *BanTracker) RecordSuccess(ip string) {
	t.mu.Lock()
	delete(t.fails, ip)
	t.mu.Unlock()
}

// BanIP applies an explicit administrative ban.
func (t *BanTracker) BanIP(ip string, until time.Time, reason string) {
	t.mu.Lock()
	t.bans[ip] = until
	t.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = t.d.ExecContext(ctx,
		`INSERT INTO ip_ban (ip, banned_until, reason, created_at) VALUES (?, ?, ?, ?)`,
		ip, until, reason, time.Now().UTC())
}

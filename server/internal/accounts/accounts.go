// Package accounts is the seam between the signalling protocol and wherever the
// operator's accounts actually live.
//
// The protocol side needs only five things (authenticate, look up, ban, unban,
// signing secret); the admin console needs the rest. Keeping both in one
// interface means the web UI and the signalling server can never disagree about
// what an account is — the original failure mode of "the file store auto-creates
// on first login, the console assumes it does not".
//
// Two backends implement it: MySQL (the production store, matching the operator's
// requirement that only they can create accounts) and a single JSON file, which
// exists because a private tool with a handful of logins should not be forced to
// run a database, and because it is the backend the protocol path is exercised
// against before anything touches MySQL.
package accounts

import (
	"errors"
	"strings"
	"time"
)

// ErrCredentials covers both "no such user" and "wrong password": a distinguishable
// failure is an account-enumeration oracle, and on a public signalling endpoint
// that is a bug, not a convenience.
var ErrCredentials = errors.New("accounts: credentials rejected")

var (
	// ErrExists means the username is taken.
	ErrExists = errors.New("accounts: username already exists")
	// ErrUnknown means the username is not in the store.
	ErrUnknown = errors.New("accounts: no such account")
	// ErrDisabled means the operator turned the account off.
	ErrDisabled = errors.New("accounts: account disabled")
	// ErrBadUsername is returned for names the rest of the system cannot key on.
	ErrBadUsername = errors.New("accounts: 用户名只能是 3-32 位字母、数字、下划线或连字符")
	// ErrBadPassword is returned for obviously too-short secrets.
	ErrBadPassword = errors.New("accounts: 密码至少 8 位")
)

// Account is one login identity.
//
// MemberID is stable once issued: it is what the ban list, retained room seats and
// every peer's roster are keyed by, so renaming an account must never change it.
// Role decides who may open the web console. It is the same three values the
// existing `users.role` column already uses, so the console and the old admin API
// cannot disagree about what "owner" means.
const (
	RoleOwner = "owner"
	RoleAdmin = "admin"
	RoleUser  = "user"
)

type Account struct {
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	MemberID  string    `json:"member_id"`
	Nickname  string    `json:"nickname"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
}

// Store is everything the signalling server and the admin console need.
//
// Authenticate must never create an account: on this deployment accounts exist only
// because the operator made them in the console. That is the one behavioural
// difference from the reference server that started this port, so it is stated in the
// interface rather than left to each backend's memory.
type Store interface {
	Authenticate(username, password, nickname string) (*Account, error)
	AccountOf(username string) (*Account, bool)
	UsernameOf(memberID string) (*Account, bool)
	SigningSecret() []byte

	Ban(ownerID, memberID, reason string) error
	Unban(ownerID, memberID string) error
	IsBanned(ownerID, memberID string) bool

	List() ([]Account, error)
	Create(username, password, nickname string) (*Account, error)
	SetPassword(username, password string) error
	Rename(username, next string) error
	SetNickname(username, nickname string) error
	SetRole(username, role string) error
	SetDisabled(username string, disabled bool) error
	Delete(username string) error
}

// NormalizeUsername applies the single username rule every backend must agree on.
//
// The name doubles as a key inside signal.json, a MySQL column, and the peer label
// other members see, so anything that could be confused for markup or a path
// separator is refused at the door rather than half-working in one of those places.
func NormalizeUsername(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(raw))
	if len(name) < 3 || len(name) > 32 {
		return "", ErrBadUsername
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return "", ErrBadUsername
		}
	}
	return name, nil
}

// ValidRole is the one place the role vocabulary is checked.
func ValidRole(role string) bool {
	switch role {
	case RoleOwner, RoleAdmin, RoleUser:
		return true
	}
	return false
}

// CheckPassword is the shared minimum for operator-created secrets.
func CheckPassword(pw string) error {
	if len([]byte(pw)) < 8 {
		return ErrBadPassword
	}
	return nil
}

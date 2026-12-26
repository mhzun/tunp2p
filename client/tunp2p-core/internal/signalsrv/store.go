// Package signalsrv is the reference signalling server of
// docs/signaling-protocol.md.
//
// It speaks the exact types declared in internal/signaling: the wire format has
// one owner (wire.go) and this package only adds the decisions the client cannot
// make for itself, which is what makes the two sides impossible to drift apart.
//
// Trust model, from the protocol document: the server is authoritative for
// membership and address gossip and deliberately NOT for identity. It therefore
// stores room passwords in clear text, forwards public keys verbatim, and never
// sees plaintext tunnel payloads. Anything a real deployment wants to keep from
// the operator has to move into the data-plane handshake, not into this code.
package signalsrv

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

const (
	storeFileName = "signal.json"

	// pbkdf2Iterations, saltBytes and hashBytes are fixed by §9 of the protocol
	// document. The iteration count is what makes a stolen signal.json expensive
	// to crack offline, so changing it later means a migration, not a tweak.
	pbkdf2Iterations = 120_000
	saltBytes        = 16
	hashBytes        = 32

	// secretBytes is the length of the HMAC key that signs session tokens.
	secretBytes = 32

	// firstMemberNumber is where the M-<n> sequence starts. M-1000 stays unused
	// so a hand-edited store can never collide with a generated id.
	firstMemberNumber = 1000

	// storeFormat guards against a future schema being read as the old one.
	storeFormat = 1
)

// ErrCredentials is the single reason a login can be refused. Account-not-found
// and wrong-password deliberately return the same value, because any
// distinguishable failure is an account-enumeration oracle (§3).
var ErrCredentials = errors.New("signalsrv: credentials rejected")

// Account is one login identity. MemberID never changes once issued: it is the
// key the ban list, retained seats and peers' tables are all indexed by.
type Account struct {
	Username  string
	MemberID  string
	Nickname  string
	Salt      []byte
	Hash      []byte
	FirstSeen int64
}

// Ban records one removal that must survive a restart. Only permanent bans are
// stored, and they are keyed by the room owner rather than the room: rooms live
// in memory only (§4), so a room id would evaporate together with the ban it was
// supposed to outlive.
type Ban struct {
	OwnerID  string
	MemberID string
	Reason   string
	At       int64
}

// persistedAccount mirrors Account with the byte fields encoded the way the
// document is supposed to read: base64 for salt and hash.
type persistedAccount struct {
	MemberID  string `json:"member_id"`
	Nickname  string `json:"nickname"`
	Salt      string `json:"salt"`
	Hash      string `json:"hash"`
	FirstSeen int64  `json:"first_seen"`
}

type persistedBan struct {
	MemberID string `json:"member_id"`
	Reason   string `json:"reason,omitempty"`
	At       int64  `json:"at"`
}

type storeDocument struct {
	Format     int                         `json:"format"`
	Secret     string                      `json:"secret"`
	NextMember int                         `json:"next_member_number"`
	Accounts   map[string]persistedAccount `json:"accounts"`
	Bans       map[string][]persistedBan   `json:"bans"`
}

// Store is the on-disk half of the server: accounts, the signing secret and the
// permanent ban list. Everything it holds is written atomically; everything it
// does not hold (rooms, seats, PSKs) is intentionally rebuildable.
type Store struct {
	mu       sync.Mutex
	dir      string
	path     string
	secret   []byte
	nextID   int
	accounts map[string]*Account
	bans     map[string]map[string]*Ban
}

// OpenStore loads <dir>/signal.json, creating the file on first run.
//
// A corrupt document is an error rather than a silent reset: wiping the account
// table would leave every issued token unverifiable and every member id fresh,
// which is far worse than refusing to start.
func OpenStore(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("signalsrv: data directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("signalsrv: create data dir: %w", err)
	}
	s := &Store{
		dir:      dir,
		path:     filepath.Join(dir, storeFileName),
		nextID:   firstMemberNumber,
		accounts: map[string]*Account{},
		bans:     map[string]map[string]*Ban{},
	}
	raw, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if s.secret, err = newSecret(); err != nil {
			return nil, err
		}
		if err := s.save(); err != nil {
			return nil, err
		}
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("signalsrv: read store: %w", err)
	}

	var doc storeDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("signalsrv: parse %s: %w", storeFileName, err)
	}
	secret, err := hex.DecodeString(doc.Secret)
	if err != nil || len(secret) < secretBytes {
		return nil, fmt.Errorf("signalsrv: %s carries an unusable signing secret", storeFileName)
	}
	s.secret = secret
	s.nextID = doc.NextMember
	if s.nextID < firstMemberNumber {
		s.nextID = firstMemberNumber
	}
	for username, pa := range doc.Accounts {
		salt, err := base64.StdEncoding.DecodeString(pa.Salt)
		if err != nil {
			return nil, fmt.Errorf("signalsrv: account %q salt: %w", username, err)
		}
		hash, err := base64.StdEncoding.DecodeString(pa.Hash)
		if err != nil {
			return nil, fmt.Errorf("signalsrv: account %q hash: %w", username, err)
		}
		if len(salt) != saltBytes || len(hash) != hashBytes || pa.MemberID == "" {
			return nil, fmt.Errorf("signalsrv: account %q is malformed", username)
		}
		s.accounts[username] = &Account{
			Username:  username,
			MemberID:  pa.MemberID,
			Nickname:  pa.Nickname,
			Salt:      salt,
			Hash:      hash,
			FirstSeen: pa.FirstSeen,
		}
	}
	for ownerID, list := range doc.Bans {
		inner := map[string]*Ban{}
		for _, b := range list {
			if b.MemberID == "" {
				continue
			}
			inner[b.MemberID] = &Ban{OwnerID: ownerID, MemberID: b.MemberID, Reason: b.Reason, At: b.At}
		}
		if len(inner) > 0 {
			s.bans[ownerID] = inner
		}
	}
	return s, nil
}

// SigningSecret returns the token key. The bytes belong to the store: callers
// must not mutate them and must never log them.
func (s *Store) SigningSecret() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.secret
}

// AccountOf looks an account up by username.
func (s *Store) AccountOf(username string) (*Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[username]
	if !ok {
		return nil, false
	}
	clone := *a
	return &clone, true
}

// MemberIDOf resolves a username to its stable member id, used to re-derive an
// identity from a token payload without decoding the token twice.
func (s *Store) MemberIDOf(username string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accounts[username]
	if !ok {
		return "", false
	}
	return a.MemberID, true
}

// UsernameOf resolves a member id back to the account name, so a reconnect that
// only carries a token can still report a nickname.
func (s *Store) UsernameOf(memberID string) (*Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.accounts {
		if a.MemberID == memberID {
			clone := *a
			return &clone, true
		}
	}
	return nil, false
}

// Login checks a password, creating the account on first sight because the
// protocol has no register frame (§3).
func (s *Store) Login(username, password, nickname string) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if acct, ok := s.accounts[username]; ok {
		if !hmac.Equal(deriveKey(password, acct.Salt), acct.Hash) {
			return nil, ErrCredentials
		}
		if nickname != "" && nickname != acct.Nickname {
			acct.Nickname = nickname
			if err := s.save(); err != nil {
				return nil, err
			}
		}
		clone := *acct
		return &clone, nil
	}

	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("signalsrv: generate salt: %w", err)
	}
	s.nextID++
	acct := &Account{
		Username:  username,
		MemberID:  fmt.Sprintf("M-%d", s.nextID),
		Nickname:  nickname,
		Salt:      salt,
		Hash:      deriveKey(password, salt),
		FirstSeen: time.Now().Unix(),
	}
	if acct.Nickname == "" {
		acct.Nickname = username
	}
	s.accounts[username] = acct
	if err := s.save(); err != nil {
		delete(s.accounts, username)
		return nil, err
	}
	clone := *acct
	return &clone, nil
}

// Ban records a permanent removal of memberID from any room owned by ownerID.
func (s *Store) Ban(ownerID, memberID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bans[ownerID] == nil {
		s.bans[ownerID] = map[string]*Ban{}
	}
	s.bans[ownerID][memberID] = &Ban{OwnerID: ownerID, MemberID: memberID, Reason: reason, At: time.Now().Unix()}
	return s.save()
}

// Unban lifts a stored ban. Deleting the last entry also drops the owner's map so
// the document does not accumulate empty rooms forever.
func (s *Store) Unban(ownerID, memberID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inner, ok := s.bans[ownerID]
	if !ok {
		return nil
	}
	if _, ok := inner[memberID]; !ok {
		return nil
	}
	delete(inner, memberID)
	if len(inner) == 0 {
		delete(s.bans, ownerID)
	}
	return s.save()
}

// IsBanned reports whether the owner of a room has permanently removed this
// member. Enforced at join time only: a ban cannot evict an open socket, which is
// what member_ban is for.
func (s *Store) IsBanned(ownerID, memberID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	inner, ok := s.bans[ownerID]
	if !ok {
		return false
	}
	_, ok = inner[memberID]
	return ok
}

// deriveKey is the stored password hash. sha256 is the documented PRF; a
// different choice would invalidate every existing signal.json.
func deriveKey(password string, salt []byte) []byte {
	return pbkdf2.Key([]byte(password), salt, pbkdf2Iterations, hashBytes, sha256.New)
}

func newSecret() ([]byte, error) {
	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("signalsrv: generate signing secret: %w", err)
	}
	return b, nil
}

// save writes the document atomically. The caller holds s.mu; a concurrent save
// from two goroutines would otherwise interleave a half-written rename.
func (s *Store) save() error {
	doc := storeDocument{
		Format:     storeFormat,
		Secret:     hex.EncodeToString(s.secret),
		NextMember: s.nextID,
		Accounts:   make(map[string]persistedAccount, len(s.accounts)),
		Bans:       make(map[string][]persistedBan, len(s.bans)),
	}
	for username, a := range s.accounts {
		doc.Accounts[username] = persistedAccount{
			MemberID:  a.MemberID,
			Nickname:  a.Nickname,
			Salt:      base64.StdEncoding.EncodeToString(a.Salt),
			Hash:      base64.StdEncoding.EncodeToString(a.Hash),
			FirstSeen: a.FirstSeen,
		}
	}
	for ownerID, inner := range s.bans {
		list := make([]persistedBan, 0, len(inner))
		for _, b := range inner {
			list = append(list, persistedBan{MemberID: b.MemberID, Reason: b.Reason, At: b.At})
		}
		doc.Bans[ownerID] = list
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("signalsrv: encode store: %w", err)
	}
	raw = append(raw, '\n')

	// A unique temp name, not a shared ".tmp": two server processes pointed at
	// the same directory would otherwise rename each other's partial file.
	tmp, err := os.CreateTemp(s.dir, storeFileName+".*")
	if err != nil {
		return fmt.Errorf("signalsrv: open temp store: %w", err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("signalsrv: write temp store: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("signalsrv: sync temp store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("signalsrv: close temp store: %w", err)
	}
	if err := os.Rename(name, s.path); err != nil {
		return fmt.Errorf("signalsrv: replace store: %w", err)
	}
	return nil
}

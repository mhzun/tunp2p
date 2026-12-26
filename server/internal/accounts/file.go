package accounts

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// FileStore keeps accounts, the token-signing secret and permanent bans in one
// JSON document under the data directory.
//
// It is the backend for a private deployment (and the one the protocol path is
// tested against): a handful of logins does not justify running a database, and a
// single atomic rename means a crash mid-write cannot leave half an account file
// behind. MySQL remains the default for the operator's server, where the console
// and other tooling already live in the DB.
type FileStore struct {
	mu   sync.Mutex
	path string
	doc  *fileDocument
}

type persistedAccount struct {
	MemberID     string `json:"member_id"`
	Nickname     string `json:"nickname"`
	Role         string `json:"role,omitempty"`
	PasswordHash string `json:"password_hash"`
	Disabled     bool   `json:"disabled,omitempty"`
	CreatedAt    int64  `json:"created_at"`
}

type persistedBan struct {
	MemberID string `json:"member_id"`
	Reason   string `json:"reason,omitempty"`
	At       int64  `json:"at"`
}

type fileDocument struct {
	Format     int32                         `json:"format"`
	Secret     string                        `json:"secret"`
	NextMember int                           `json:"next_member_number"`
	Accounts   map[string]persistedAccount   `json:"accounts"`
	Bans       map[string][]persistedBan     `json:"bans"`
}

const fileFormat = 2

// OpenFileStore loads <dir>/accounts.json, creating it on first run.
//
// A document that cannot be parsed is refused rather than silently reset: an empty
// account file means nobody can log in, and finding that out at 2am is worse than
// failing to start now.
func OpenFileStore(dir string) (*FileStore, error) {
	if dir == "" {
		return nil, errors.New("accounts: 数据目录不能为空")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("accounts: create dir: %w", err)
	}
	path := filepath.Join(dir, "accounts.json")
	st := &FileStore{path: path}

	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		st.doc = newDocument()
		if err := st.save(); err != nil {
			return nil, err
		}
		return st, nil
	case err != nil:
		return nil, fmt.Errorf("accounts: read: %w", err)
	}

	doc := newDocument()
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("accounts: %s 解析失败（先修复或恢复备份，别删了重开）: %w", path, err)
	}
	if doc.Format != fileFormat {
		return nil, fmt.Errorf("accounts: %s 的格式版本是 %d，本程序只认 %d", path, doc.Format, fileFormat)
	}
	if doc.Secret == "" {
		doc.Secret = randomHex(32) // 老文件没有密钥时补一个：只影响未过期令牌，不影响账号
	}
	if doc.Accounts == nil {
		doc.Accounts = map[string]persistedAccount{}
	}
	if doc.Bans == nil {
		doc.Bans = map[string][]persistedBan{}
	}
	if doc.NextMember <= 0 {
		doc.NextMember = 1001
	}
	st.doc = doc
	return st, nil
}

func newDocument() *fileDocument {
	return &fileDocument{
		Format:     fileFormat,
		Secret:     randomHex(32),
		NextMember: 1001,
		Accounts:   map[string]persistedAccount{},
		Bans:       map[string][]persistedBan{},
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("accounts: crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// save writes atomically: temp file in the same directory, then rename.
//
// Writing in place would leave a truncated JSON on disk if the process died
// mid-write, and the next start would refuse to open it (see OpenFileStore).
func (s *FileStore) save() error {
	b, err := json.MarshalIndent(s.doc, "", "  ")
	if err != nil {
		return fmt.Errorf("accounts: encode: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("accounts: write: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("accounts: replace: %w", err)
	}
	return nil
}

// SigningSecret is the HMAC key for device-bound session tokens.
func (s *FileStore) SigningSecret() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := hex.DecodeString(s.doc.Secret)
	if err != nil {
		// 十六进制串是自己在 save 之前生成/校验过的；真出问题时退回按字节取，
		// 也比 panic 让整机信令服务倒下要好。
		return []byte(s.doc.Secret)
	}
	return raw
}

func view(username string, a persistedAccount) Account {
	return Account{
		Username:  username,
		Role:      roleOrDefault(a.Role),
		MemberID:  a.MemberID,
		Nickname:  a.Nickname,
		Disabled:  a.Disabled,
		CreatedAt: time.Unix(a.CreatedAt, 0).UTC(),
	}
}

// Authenticate verifies the password and, when the caller sent one, updates the
// nickname. It never creates an account — see Store.
func (s *FileStore) Authenticate(username, password, nickname string) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acct, ok := s.doc.Accounts[username]
	if !ok || bcrypt.CompareHashAndPassword([]byte(acct.PasswordHash), []byte(password)) != nil {
		return nil, ErrCredentials
	}
	if acct.Disabled {
		return nil, ErrDisabled
	}
	if nickname != "" && nickname != acct.Nickname {
		acct.Nickname = nickname
		s.doc.Accounts[username] = acct
		if err := s.save(); err != nil {
			return nil, err
		}
	}
	out := view(username, acct)
	return &out, nil
}

func (s *FileStore) AccountOf(username string) (*Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.doc.Accounts[username]
	if !ok {
		return nil, false
	}
	out := view(username, acct)
	return &out, true
}

func (s *FileStore) UsernameOf(memberID string) (*Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, acct := range s.doc.Accounts {
		if acct.MemberID == memberID {
			out := view(name, acct)
			return &out, true
		}
	}
	return nil, false
}

func (s *FileStore) List() ([]Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Account, 0, len(s.doc.Accounts))
	for name, acct := range s.doc.Accounts {
		out = append(out, view(name, acct))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

func (s *FileStore) Create(username, password, nickname string) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, dup := s.doc.Accounts[username]; dup {
		return nil, ErrExists
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return nil, fmt.Errorf("accounts: hash: %w", err)
	}
	acct := persistedAccount{
		Role:         RoleUser,
		MemberID:     fmt.Sprintf("M-%d", s.doc.NextMember),
		Nickname:     nickname,
		PasswordHash: string(hash),
		CreatedAt:    time.Now().UTC().Unix(),
	}
	if acct.Nickname == "" {
		acct.Nickname = username
	}
	s.doc.NextMember++
	s.doc.Accounts[username] = acct
	if err := s.save(); err != nil {
		return nil, err
	}
	out := view(username, acct)
	return &out, nil
}

func (s *FileStore) SetPassword(username, password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.doc.Accounts[username]
	if !ok {
		return ErrUnknown
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return fmt.Errorf("accounts: hash: %w", err)
	}
	acct.PasswordHash = string(hash)
	s.doc.Accounts[username] = acct
	return s.save()
}

// Rename moves the key while keeping MemberID: peers, bans and retained seats all
// point at the member id, so an account must survive being renamed.
func (s *FileStore) Rename(username, next string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if username == next {
		return nil
	}
	acct, ok := s.doc.Accounts[username]
	if !ok {
		return ErrUnknown
	}
	if _, dup := s.doc.Accounts[next]; dup {
		return ErrExists
	}
	delete(s.doc.Accounts, username)
	if acct.Nickname == "" || acct.Nickname == username {
		// 昵称没被人特意改过时跟着名字走；否则改名把自定义昵称冲掉，
		// 而 MySQL 后端不会——两个后端不一致比哪一边都糟。
		acct.Nickname = next
	}
	s.doc.Accounts[next] = acct
	return s.save()
}

func (s *FileStore) SetNickname(username, nickname string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.doc.Accounts[username]
	if !ok {
		return ErrUnknown
	}
	acct.Nickname = nickname
	s.doc.Accounts[username] = acct
	return s.save()
}

// SetRole is how the owner bootstrap and the console promote an account: Create
// always makes a plain client account, because "any login that can create an
// account" must never be able to mint an owner.
func (s *FileStore) SetRole(username, role string) error {
	if !ValidRole(role) {
		return fmt.Errorf("accounts: 未知角色 %q", role)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.doc.Accounts[username]
	if !ok {
		return ErrUnknown
	}
	acct.Role = role
	s.doc.Accounts[username] = acct
	return s.save()
}

func roleOrDefault(role string) string {
	if role == "" {
		return RoleUser
	}
	return role
}

func (s *FileStore) SetDisabled(username string, disabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	acct, ok := s.doc.Accounts[username]
	if !ok {
		return ErrUnknown
	}
	acct.Disabled = disabled
	s.doc.Accounts[username] = acct
	return s.save()
}

func (s *FileStore) Delete(username string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.doc.Accounts[username]; !ok {
		return ErrUnknown
	}
	delete(s.doc.Accounts, username)
	return s.save()
}

func (s *FileStore) Ban(ownerID, memberID, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.doc.Bans[ownerID] {
		if b.MemberID == memberID {
			return nil
		}
	}
	s.doc.Bans[ownerID] = append(s.doc.Bans[ownerID], persistedBan{
		MemberID: memberID, Reason: reason, At: time.Now().UTC().Unix(),
	})
	return s.save()
}

func (s *FileStore) Unban(ownerID, memberID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := make([]persistedBan, 0, len(s.doc.Bans[ownerID]))
	for _, b := range s.doc.Bans[ownerID] {
		if b.MemberID != memberID {
			kept = append(kept, b)
		}
	}
	if len(kept) == 0 {
		delete(s.doc.Bans, ownerID)
	} else {
		s.doc.Bans[ownerID] = kept
	}
	return s.save()
}

func (s *FileStore) IsBanned(ownerID, memberID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.doc.Bans[ownerID] {
		if b.MemberID == memberID {
			return true
		}
	}
	return false
}

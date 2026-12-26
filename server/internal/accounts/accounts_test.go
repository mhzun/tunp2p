package accounts

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The contract these backends must honour is small but load-bearing, and the two
// implementations have already drifted once (rename clobbering a custom nickname on
// one side and not the other). These tests exist so the next drift is a failing test
// rather than an operator surprise.

func writeFile(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o600)
}

// 说明：MySQL 后端与文件后端共用同一套语义（不自动注册、改名不换成员 ID、停用即拒）。
// 这里只对着文件后端断言，是因为它不需要外部数据库；MySQL 实现的等价性由
// deploy/selfcheck.py 在真机上跑同一组断言兜住（包括"陌生账号不能靠登录注册"）。
func newFileStore(t *testing.T) *FileStore {
	t.Helper()
	st, err := OpenFileStore(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	return st
}

func mustCreate(t *testing.T, s Store, name, pw, nick string) *Account {
	t.Helper()
	a, err := s.Create(name, pw, nick)
	if err != nil {
		t.Fatalf("Create(%s): %v", name, err)
	}
	return a
}

func TestAuthenticateNeverRegisters(t *testing.T) {
	st := newFileStore(t)
	if _, err := st.Authenticate("ghost", "whatever", ""); !errors.Is(err, ErrCredentials) {
		t.Fatalf("未知账号必须走 ErrCredentials（不给枚举留差异），得到 %v", err)
	}
	if _, exists := st.AccountOf("ghost"); exists {
		t.Fatal("登录把不存在的账号建出来了：这台服务器就没了“只能后台建号”的保证")
	}
}

func TestDisabledAccountCannotAuthenticate(t *testing.T) {
	st := newFileStore(t)
	mustCreate(t, st, "player", "Passw0rd!", "")
	if err := st.SetDisabled("player", true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authenticate("player", "Passw0rd!", ""); !errors.Is(err, ErrDisabled) {
		t.Fatalf("停用后还能登录？得到 %v", err)
	}
	if err := st.SetDisabled("player", false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authenticate("player", "Passw0rd!", ""); err != nil {
		t.Fatalf("重新启用后应能登录: %v", err)
	}
}

// Rename must not move the member id: bans, retained seats and peers' tables are keyed
// by it, so a rename that changes it would silently unban people.
func TestRenameKeepsMemberID(t *testing.T) {
	st := newFileStore(t)
	created := mustCreate(t, st, "alice", "Passw0rd!", "")
	if err := st.Rename("alice", "alice2"); err != nil {
		t.Fatal(err)
	}
	got, ok := st.AccountOf("alice2")
	if !ok || got.MemberID != created.MemberID {
		t.Fatalf("改名后成员 ID 变了: %+v (原 %s)", got, created.MemberID)
	}
	if _, ok := st.AccountOf("alice"); ok {
		t.Fatal("旧用户名还能查到，等于两个名字指向同一个人")
	}
}

// Nickname is the display name the operator chose; renaming the login must not eat it.
func TestRenameKeepsCustomNickname(t *testing.T) {
	st := newFileStore(t)
	mustCreate(t, st, "bob", "Passw0rd!", "阿鲍")
	if err := st.Rename("bob", "bob2"); err != nil {
		t.Fatal(err)
	}
	got, _ := st.AccountOf("bob2")
	if got.Nickname != "阿鲍" {
		t.Fatalf("改名把自定义昵称冲掉了: %q", got.Nickname)
	}
}

func TestBansAreScopedToTheOwner(t *testing.T) {
	st := newFileStore(t)
	if err := st.Ban("M-1", "M-9", "cheat"); err != nil {
		t.Fatal(err)
	}
	if !st.IsBanned("M-1", "M-9") {
		t.Fatal("房主自己的黑名单没生效")
	}
	if st.IsBanned("M-2", "M-9") {
		t.Fatal("别的房主也被连带拉黑：黑名单必须按房主隔离")
	}
	if err := st.Unban("M-1", "M-9"); err != nil {
		t.Fatal(err)
	}
	if st.IsBanned("M-1", "M-9") {
		t.Fatal("解绑没生效")
	}
}

// The secret signs every session token: two stores that disagree about it would invalidate
// all outstanding logins, and one that regenerates it on each start would disconnect
// everyone on every restart.
func TestSigningSecretSurvivesReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	first, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustCreate(t, first, "carol", "Passw0rd!", "")
	again, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(first.SigningSecret()) != string(again.SigningSecret()) {
		t.Fatal("重开换了签名密钥，所有在线令牌会集体失效")
	}
	if _, ok := again.AccountOf("carol"); !ok {
		t.Fatal("重开丢了账号")
	}
}

func TestCorruptDocumentIsRefusedNotReset(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if _, err := OpenFileStore(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "accounts.json")
	if err := writeFile(path, "{ this is not json"); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileStore(dir); err == nil {
		t.Fatal("坏文件被当成空库静默重建，等于把所有人的号抹了")
	}
}

func TestUsernameAndPasswordRules(t *testing.T) {
	for _, bad := range []string{"", "ab", "a b", "有中文", "x/../y", "ok user"} {
		if _, err := NormalizeUsername(bad); err == nil {
			t.Errorf("用户名 %q 本该被拒", bad)
		}
	}
	for _, ok := range []string{"mhzun", "Ab-c_9", "  Mhzun  "} {
		if _, err := NormalizeUsername(ok); err != nil {
			t.Errorf("用户名 %q 本该通过: %v", ok, err)
		}
	}
	if err := CheckPassword("short"); err == nil {
		t.Error("短口令该拒")
	}
	if err := CheckPassword("longenough"); err != nil {
		t.Errorf("正常口令该过: %v", err)
	}
}

func TestCreateRejectsDuplicate(t *testing.T) {
	st := newFileStore(t)
	mustCreate(t, st, "dup", "Passw0rd!", "")
	if _, err := st.Create("dup", "Passw0rd!", ""); !errors.Is(err, ErrExists) {
		t.Fatalf("重名该给 ErrExists，得到 %v", err)
	}
}

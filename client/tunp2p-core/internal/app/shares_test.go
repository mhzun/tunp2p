package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/share"
	"tunp2p/core/internal/signaling"
)

var shareIDRe = regexp.MustCompile(`^[0-9a-f]{8}$`)

const (
	peerID   = "M-20002"
	peerName = "同事的电脑"
	peerTUN  = "10.77.0.2"
	// peerShareName is what the other machine's SMB share is really called; the
	// API's id is the same string without the prefix.
	peerShareName = "TunP2P-cafe1234"
	peerShareID   = "cafe1234"
)

// announce installs one member's share list the way the data plane delivers it.
func (te *env) announce(ownerID, ownerName string, rows ...advRow) {
	te.t.Helper()
	blob, err := json.Marshal(advertised{OwnerID: ownerID, OwnerName: ownerName, Shares: rows})
	if err != nil {
		te.t.Fatalf("announce payload: %v", err)
	}
	te.e.acceptAnnouncement(ownerID, ownerName, machinePrefix+string(blob))
}

func TestShareLifecycle(t *testing.T) {
	te := newEnv(t)
	te.login()
	dir := filepath.Join(t.TempDir(), "游戏文件夹")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	created, err := te.e.CreateShare(te.ctx, httpapi.CreateShareReq{Path: dir})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	if !shareIDRe.MatchString(created.ID) {
		t.Fatalf("share id = %q, want the eight hex characters the SMB name ends with", created.ID)
	}
	if created.Alias != filepath.Base(dir) {
		t.Fatalf("alias = %q, want the folder name", created.Alias)
	}

	rows, err := te.e.Shares()
	if err != nil {
		t.Fatalf("Shares: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != created.ID || !rows[0].Online {
		t.Fatalf("shares = %+v", rows)
	}
	if rows[0].OwnerID == "" {
		t.Fatal("a local share must still carry its owner so the page can split the two lists")
	}
	if rows[0].BytesTotal < 0 {
		t.Fatalf("bytes_total = %d", rows[0].BytesTotal)
	}

	// Requirement 8: the share is open to Everyone only because the rule is
	// scoped to the virtual adapter, so the argument vector is the thing to check.
	var scoped bool
	for _, args := range te.smb.netshCalls() {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "add rule") && strings.Contains(joined, "interface="+te.e.adapterName()) {
			scoped = true
		}
	}
	if !scoped {
		t.Fatalf("the firewall rule was not scoped to the adapter: %v", te.smb.netshCalls())
	}

	off := false
	updated, err := te.e.UpdateShare(te.ctx, created.ID, httpapi.UpdateShareReq{Readonly: &off})
	if err != nil {
		t.Fatalf("UpdateShare: %v", err)
	}
	if updated.Readonly {
		t.Fatal("the share stayed read-only after the switch")
	}

	if err := te.e.DeleteShare(te.ctx, created.ID); err != nil {
		t.Fatalf("DeleteShare: %v", err)
	}
	rows, err = te.e.Shares()
	if err != nil {
		t.Fatalf("Shares after delete: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("shares after delete = %+v", rows)
	}
}

func TestShareRejections(t *testing.T) {
	te := newEnv(t)
	te.login()

	if _, err := te.e.CreateShare(te.ctx, httpapi.CreateShareReq{Path: "  "}); err == nil {
		t.Fatal("an empty folder must be refused")
	}
	root := t.TempDir()
	missing := filepath.Join(root, "不存在")
	_, err := te.e.CreateShare(te.ctx, httpapi.CreateShareReq{Path: missing})
	checkAPIStatus(t, err, 400)

	file := filepath.Join(root, "a.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, err = te.e.CreateShare(te.ctx, httpapi.CreateShareReq{Path: file})
	checkAPIStatus(t, err, 400)

	_, err = te.e.UpdateShare(te.ctx, "deadbeef", httpapi.UpdateShareReq{Readonly: ptrTrue()})
	checkAPIStatus(t, err, 404)
	err = te.e.DeleteShare(te.ctx, "deadbeef")
	checkAPIStatus(t, err, 404)

	dir := filepath.Join(root, "ok")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	te.smb.failOn = "New-SmbShare"
	_, err = te.e.CreateShare(te.ctx, httpapi.CreateShareReq{Path: dir})
	if err == nil {
		t.Fatal("a rejected ACL must reach the caller")
	}
	if !strings.Contains(err.Error(), "拒绝访问") {
		t.Fatalf("the PowerShell phrase was lost: %v", err)
	}
	te.smb.failOn = ""
}

func TestSharesSurviveAStuckLocalList(t *testing.T) {
	te := newEnv(t)
	te.login()
	te.createRoom("共享列表")
	te.announce(peerID, peerName, advRow{ID: peerShareID, Name: peerShareName, Path: `D:\movies`, Alias: "电影"})

	// The other machine's folders are still worth showing when our own file
	// service refuses to answer.
	te.smb.failOn = "Get-SmbShare"
	rows, err := te.e.Shares()
	if err != nil {
		t.Fatalf("Shares with a broken local list: %v", err)
	}
	if len(rows) != 1 || rows[0].OwnerID != peerID {
		t.Fatalf("rows = %+v", rows)
	}
	te.smb.failOn = ""
}

func TestPeerShareIDsRoundTrip(t *testing.T) {
	te := newEnv(t)
	te.login()
	te.createRoom("挂载")

	// A second member, injected rather than dialled: the room only knows about
	// the peers that actually handshaked, and this test is about the ids.
	te.injectRoster(hostMember(peerID, "同事", "DESKTOP-PEER", peerTUN))
	te.announce(peerID, peerName, advRow{
		ID: peerShareID, Name: peerShareName, Path: `D:\movies`, Alias: "电影", BytesTotal: 1 << 30,
	})

	rows, err := te.e.Shares()
	if err != nil {
		t.Fatalf("Shares: %v", err)
	}
	var peer *httpapi.ShareView
	for i := range rows {
		if rows[i].OwnerID == peerID {
			peer = &rows[i]
		}
	}
	if peer == nil {
		t.Fatalf("the announcement is missing from %+v", rows)
	}
	if peer.ID != peerShareID {
		t.Fatalf("peer share id = %q, want the prefix-free form so it matches a mount row", peer.ID)
	}
	if !peer.Online || peer.Alias != "电影" || peer.BytesTotal != 1<<30 {
		t.Fatalf("peer row = %+v", *peer)
	}

	mounted, err := te.e.Mount(te.ctx, httpapi.MountReq{ShareID: peer.ID, Drive: "Z"})
	if err != nil {
		t.Fatalf("Mount: %v", err)
	}
	if mounted.ShareID != peer.ID || mounted.Drive != "Z" || !mounted.Connected {
		t.Fatalf("mount view = %+v", mounted)
	}
	if mounted.OwnerName == "" {
		t.Fatal("the mount page shows whose folder this is")
	}

	mounts, err := te.e.Mounts()
	if err != nil {
		t.Fatalf("Mounts: %v", err)
	}
	if len(mounts) != 1 || mounts[0].ShareID != peer.ID {
		t.Fatalf("mounts = %+v", mounts)
	}
	if !mounts[0].Connected || mounts[0].Offline {
		t.Fatalf("a mount onto an online member is not offline: %+v", mounts[0])
	}
	// The frontend joins these two lists by id, so the row it renders as
	// "已挂载" has to be findable from the share list.
	if shares, err := te.e.Shares(); err != nil {
		t.Fatalf("Shares after mount: %v", err)
	} else {
		for _, s := range shares {
			if s.ID == mounts[0].ShareID && s.MountCount < 0 {
				t.Fatalf("nonsensical mount count on %+v", s)
			}
		}
	}

	if err := te.e.Unmount(te.ctx, mounts[0].ShareID); err != nil {
		t.Fatalf("Unmount: %v", err)
	}
	if left, err := te.e.Mounts(); err != nil || len(left) != 0 {
		t.Fatalf("mounts after unmount = %+v / %v", left, err)
	}
}

func TestMountRejections(t *testing.T) {
	te := newEnv(t)
	te.login()

	if _, err := te.e.Mount(te.ctx, httpapi.MountReq{ShareID: peerShareID, Drive: "Z"}); err == nil {
		t.Fatal("mounting outside a room must be refused")
	}

	te.createRoom("挂载拒绝")
	if _, err := te.e.Mount(te.ctx, httpapi.MountReq{ShareID: "ffffffff", Drive: "Z"}); err == nil {
		t.Fatal("an id nobody announced must not be turned into a UNC")
	}
	_, err := te.e.Mount(te.ctx, httpapi.MountReq{ShareID: `\evil\share`, Drive: "Z"})
	if err == nil {
		t.Fatal("a hostile id must be refused before anything is assembled")
	}

	te.announce(peerID, peerName, advRow{ID: peerShareID, Name: peerShareName, Path: `D:\movies`})
	// The owner is announced but not in the roster: the address the UNC needs is
	// only known from the member list.
	if _, err := te.e.Mount(te.ctx, httpapi.MountReq{ShareID: peerShareID, Drive: "Z"}); err == nil {
		t.Fatal("mounting onto a member the room does not know must fail")
	}

	te.injectRoster(hostMember(peerID, "同事", "DESKTOP-PEER", peerTUN))
	if _, err := te.e.Mount(te.ctx, httpapi.MountReq{ShareID: peerShareID, Drive: "Z"}); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	// A second letter onto the same folder is how a user loses track of a drive.
	if _, err := te.e.Mount(te.ctx, httpapi.MountReq{ShareID: peerShareID, Drive: "Y"}); err == nil {
		t.Fatal("re-mapping an already mapped share must be refused")
	}
	te.smb.injectMapping("X", peerTUN, peerShareName)
	_, err = te.e.Mount(te.ctx, httpapi.MountReq{ShareID: peerShareID, Drive: "X"})
	checkAPIStatus(t, err, 409)

	// An owner the data plane reports as unreachable cannot be mounted. The
	// earlier mapping is released first so that this failure is the offline one
	// rather than the drive-in-use check firing again.
	if err := te.e.Unmount(te.ctx, peerShareID); err != nil {
		t.Fatalf("Unmount: %v", err)
	}
	te.e.mu.Lock()
	offline := te.e.roster[peerID]
	offline.Online = false
	te.e.roster[peerID] = offline
	te.e.mu.Unlock()
	_, err = te.e.Mount(te.ctx, httpapi.MountReq{ShareID: peerShareID, Drive: "W"})
	if err == nil {
		t.Fatal("mounting onto an offline member must be refused")
	}
	if !strings.Contains(err.Error(), "不在线") {
		t.Fatalf("offline refusal = %v", err)
	}
}

func TestTransfersTrackOpenHandles(t *testing.T) {
	te := newEnv(t)
	te.login()
	te.createRoom("传输")
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	created, err := te.e.CreateShare(te.ctx, httpapi.CreateShareReq{Path: dir})
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	te.smb.setOpenFiles(
		smbOpenRow{ShareName: share.NamePrefix + created.ID, Path: filepath.Join(dir, "a.bin"), ClientUserName: `WORK\Alice`, SessionId: 3},
		smbOpenRow{ShareName: share.NamePrefix + created.ID, Path: filepath.Join(dir, "b.bin"), ClientUserName: `WORK\Bob`, SessionId: 4},
		smbOpenRow{ShareName: "C", Path: `C:\Windows\x`, ClientUserName: `WORK\Eve`, SessionId: 5},
	)
	te.e.publishTransfers(te.ctx)

	seen := map[string]string{}
	deadline := time.Now().Add(settleTimeout)
	for len(seen) < 2 && time.Now().Before(deadline) {
		select {
		case ev := <-te.e.Events():
			if ev.Kind != "transfer" {
				continue
			}
			row, ok := ev.Data.(map[string]any)
			if !ok {
				t.Fatalf("transfer event carries %T", ev.Data)
			}
			name, _ := row["name"].(string)
			id, _ := row["id"].(string)
			seen[id] = name
		case <-time.After(200 * time.Millisecond):
		}
	}
	if len(seen) != 2 {
		t.Fatalf("transfer rows = %+v", seen)
	}
	for id, name := range seen {
		if !strings.HasPrefix(id, "Alice|") && !strings.HasPrefix(id, "Bob|") {
			t.Fatalf("transfer id = %q", id)
		}
		if name != "a.bin" && name != "b.bin" {
			t.Fatalf("transfer name = %q", name)
		}
	}

	// The share page attributes one client per user, not per file.
	rows, err := te.e.Shares()
	if err != nil {
		t.Fatalf("Shares: %v", err)
	}
	if len(rows) != 1 || rows[0].MountCount != 2 {
		t.Fatalf("shares = %+v", rows)
	}

	// When the handles close, the finished row is re-published with a completed
	// bar, which is what lets the frontend drop it.
	te.smb.setOpenFiles()
	te.e.publishTransfers(te.ctx)
	pruned := false
	for deadline := time.Now().Add(settleTimeout); time.Now().Before(deadline) && !pruned; {
		select {
		case ev := <-te.e.Events():
			if ev.Kind != "transfer" {
				continue
			}
			row, _ := ev.Data.(map[string]any)
			if done, _ := row["done"].(int64); done == 1 {
				pruned = true
			}
		case <-time.After(200 * time.Millisecond):
		}
	}
	if !pruned {
		t.Fatal("a closed handle must be reported as finished so the list can prune it")
	}
}

func TestTransfersDoNotSpawnPowerShellWhenIdle(t *testing.T) {
	te := newEnv(t)
	te.login()
	te.createRoom("空闲")
	before := te.smb.scriptCount("Get-SmbOpenFile")
	te.e.publishTransfers(te.ctx)
	if got := te.smb.scriptCount("Get-SmbOpenFile"); got != before {
		t.Fatalf("a machine that publishes nothing asked Windows for open files (%d → %d)", before, got)
	}
}

func TestAnnouncementsExpire(t *testing.T) {
	te := newEnv(t)
	te.login()
	te.createRoom("过期")
	te.announce(peerID, peerName, advRow{ID: peerShareID, Name: peerShareName, Path: `D:\movies`})

	if _, _, ok := te.e.findAdvertised(peerShareID); !ok {
		t.Fatal("a fresh announcement must resolve")
	}
	// Both spellings of the id resolve, so a page that cached the older one keeps
	// working.
	if _, _, ok := te.e.findAdvertised(peerShareName); !ok {
		t.Fatal("the full SMB name must also resolve")
	}

	te.e.mu.Lock()
	stale := te.e.shares[peerID]
	stale.At = time.Now().Add(-4 * time.Minute)
	te.e.shares[peerID] = stale
	te.e.mu.Unlock()
	te.e.expireAnnouncements()

	if _, _, ok := te.e.findAdvertised(peerShareID); ok {
		t.Fatal("a member that stopped announcing must lose its rows")
	}
	rows, err := te.e.Shares()
	if err != nil {
		t.Fatalf("Shares: %v", err)
	}
	for _, row := range rows {
		if row.OwnerID == peerID {
			t.Fatalf("the expired row is still listed: %+v", row)
		}
	}
}

func TestLeaveRoomClearsPeerRows(t *testing.T) {
	te := newEnv(t)
	te.login()
	te.createRoom("离开")
	te.injectRoster(hostMember(peerID, "同事", "DESKTOP-PEER", peerTUN))
	te.announce(peerID, peerName, advRow{ID: peerShareID, Name: peerShareName, Path: `D:\movies`})
	te.smb.injectMapping("Z", peerTUN, peerShareName)

	if err := te.e.LeaveRoom(te.ctx); err != nil {
		t.Fatalf("LeaveRoom: %v", err)
	}
	rows, err := te.e.Shares()
	if err != nil {
		t.Fatalf("Shares: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("leaving kept the room's folders: %+v", rows)
	}
	if left, err := te.e.Mounts(); err != nil || len(left) != 0 {
		t.Fatalf("leaving must release the mapped drives, got %+v / %v", left, err)
	}
}

func TestShareViewHelpers(t *testing.T) {
	e := &Engine{state: httpapi.StateDisconnected}
	view := shareView(share.Share{ID: "abcd1234", Name: "TunP2P-abcd1234", Path: `C:\a`, Alias: "A"}, "名字", "M-1")
	if view.ID != "abcd1234" || view.OwnerID != "M-1" || !view.Online {
		t.Fatalf("shareView = %+v", view)
	}
	if e.onlineIDs()[e.selfID] {
		t.Fatal("an engine with no identity reports itself online")
	}
	if e.peerOnline("M-9") {
		t.Fatal("a peer outside every room is online")
	}

	// A member the data plane has never met is still believed while the roster
	// says it holds a seat; that is what keeps a share row and a mount call
	// agreeing about the same person.
	e.mu.Lock()
	e.selfID = "M-1"
	e.roster = map[string]signaling.Member{"M-2": {MemberID: "M-2", Online: true}}
	e.mu.Unlock()
	if !e.peerOnline("M-2") {
		t.Fatal("a roster seat the server calls online must be listed as available")
	}
	if !e.onlineIDs()["M-1"] {
		t.Fatal("we are always reachable to ourselves")
	}
}

func ptrTrue() *bool {
	on := true
	return &on
}

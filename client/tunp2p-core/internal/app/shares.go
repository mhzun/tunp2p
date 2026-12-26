package app

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/share"
	"tunp2p/core/internal/signaling"
)

const (
	// shareListTimeout bounds the enumeration behind GET /api/shares and
	// GET /api/mounts. The page asks with a ten second budget, so this stays
	// inside it and the user still gets our Chinese reason rather than the
	// shell's generic timeout.
	//
	// It cannot be much smaller than that either: listing goes through
	// powershell.exe, and the first one in a session pays the CLR and the SMB
	// module from disk — measured on a real machine at 6.3s cold against 3.8s
	// warm. A budget sized for the warm call makes whoever opens the files page
	// first eat a failure that is only our own deadline.
	shareListTimeout = 9 * time.Second
	// sizeTTL is how long a folder's reported capacity is believed. A game
	// folder's size changes on the order of days, not requests.
	sizeTTL = 10 * time.Minute
	// sizeBudget caps one walk. A share pointed at a huge library must not turn
	// the shares page into a disk benchmark.
	sizeBudget = 2 * time.Second
	// announceTimeout bounds the re-flood that leaving a room triggers.
	announceTimeout = 8 * time.Second
)

// sizeCache holds the last measured capacity of each shared folder.
type sizeCache struct {
	mu   sync.Mutex
	rows map[string]sizeRow
}

type sizeRow struct {
	bytes int64
	at    time.Time
}

func newSizeCache() *sizeCache {
	return &sizeCache{rows: map[string]sizeRow{}}
}

// total reports the folder's size, walking it when the cached answer is stale.
//
// A truncated walk keeps the previous number rather than publishing a partial
// one: a capacity column that reads 40% of a library is worse than one that is
// ten minutes behind, and the fresh timestamp stops the next request from
// starting the same walk again.
func (c *sizeCache) total(path string) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	row := c.rows[path]
	if time.Since(row.at) < sizeTTL {
		return row.bytes
	}

	ctx, cancel := context.WithTimeout(context.Background(), sizeBudget)
	defer cancel()
	var total int64
	truncated := false
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			truncated = true
			return fs.SkipAll
		}
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		truncated = true
	}
	if truncated {
		c.rows[path] = sizeRow{bytes: row.bytes, at: time.Now()}
		return row.bytes
	}
	c.rows[path] = sizeRow{bytes: total, at: time.Now()}
	return total
}

// Shares answers GET /api/shares: our own exports plus every folder another
// member has advertised to the room.
//
// The frontend splits the two by owner_id, so a row must carry the member id of
// whoever publishes it rather than the id of whoever told us about it.
func (e *Engine) Shares() ([]httpapi.ShareView, error) {
	ctx, cancel := context.WithTimeout(e.baseContext(), shareListTimeout)
	defer cancel()

	self := e.selfIdentity()
	online := e.onlineIDs()

	out := make([]httpapi.ShareView, 0, 8)
	local, err := e.shrMgr.Local(ctx)
	if err != nil {
		// The peer rows are still worth showing, and a machine without the file
		// service running has no business failing the whole page.
		e.log.Debug("local share list failed", "err", err)
	}
	e.mu.RLock()
	clients := map[string]int{}
	for name, n := range e.shareClients {
		clients[name] = n
	}
	e.mu.RUnlock()
	for _, s := range local {
		out = append(out, httpapi.ShareView{
			ID:         s.ID,
			OwnerID:    self,
			OwnerName:  e.nickname(),
			Path:       s.Path,
			Alias:      s.Alias,
			Readonly:   s.Readonly,
			Online:     true,
			MountCount: clients[s.Name],
			BytesTotal: e.sizes.total(s.Path),
		})
	}

	e.mu.RLock()
	advertised := make([]advertised, 0, len(e.shares))
	for _, adv := range e.shares {
		if adv.OwnerID == self {
			continue
		}
		advertised = append(advertised, adv)
	}
	e.mu.RUnlock()
	for _, adv := range advertised {
		isOnline := online[adv.OwnerID]
		for _, row := range adv.Shares {
			out = append(out, httpapi.ShareView{
				ID:         shareIDOf(row.Name),
				OwnerID:    adv.OwnerID,
				OwnerName:  adv.OwnerName,
				Path:       row.Path,
				Alias:      aliasOr(row.Alias, row.Path),
				Readonly:   row.Readonly,
				Online:     isOnline,
				BytesTotal: row.BytesTotal,
			})
		}
	}
	sortSharesByName(out)
	return out, nil
}

// mustShares is the list wrapped the way the shares event carries it.
func (e *Engine) mustShares() any {
	rows, err := e.Shares()
	if err != nil || rows == nil {
		rows = []httpapi.ShareView{}
	}
	return map[string]any{"shares": rows}
}

// CreateShare publishes one folder and tells the room about it.
func (e *Engine) CreateShare(ctx context.Context, req httpapi.CreateShareReq) (httpapi.ShareView, error) {
	if e.stopped() {
		return httpapi.ShareView{}, errStopped
	}
	if strings.TrimSpace(req.Path) == "" {
		return httpapi.ShareView{}, failf(400, "共享目录不能为空")
	}
	created, err := e.shrMgr.Create(ctx, req.Path, req.Alias, req.Readonly)
	if err != nil {
		return httpapi.ShareView{}, shareError(err)
	}
	e.afterShareChange(ctx)
	view := shareView(created, e.nickname(), e.selfIdentity())
	view.BytesTotal = e.sizes.total(created.Path)
	return view, nil
}

// UpdateShare flips one of our folders between read-only and writable.
func (e *Engine) UpdateShare(ctx context.Context, id string, req httpapi.UpdateShareReq) (httpapi.ShareView, error) {
	if e.stopped() {
		return httpapi.ShareView{}, errStopped
	}
	if req.Readonly == nil {
		return httpapi.ShareView{}, failf(400, "缺少权限字段")
	}
	updated, err := e.shrMgr.SetReadonly(ctx, id, *req.Readonly)
	if err != nil {
		return httpapi.ShareView{}, shareError(err)
	}
	// A peer holding a writable handle does not lose it when the flag flips, but
	// every new open honours it; re-announcing is what stops the room from
	// showing a stale permission.
	e.afterShareChange(ctx)
	view := shareView(updated, e.nickname(), e.selfIdentity())
	view.BytesTotal = e.sizes.total(updated.Path)
	return view, nil
}

// DeleteShare withdraws one of our folders.
//
// The drives members mapped onto it stay mounted until they unmount them; SMB
// has no way to revoke a client's letter from here, and the next access fails
// with the ordinary "network path not found", which the member can see.
func (e *Engine) DeleteShare(ctx context.Context, id string) error {
	if e.stopped() {
		return errStopped
	}
	if err := e.shrMgr.Delete(ctx, id); err != nil {
		return shareError(err)
	}
	e.afterShareChange(ctx)
	return nil
}

// afterShareChange refreshes the list everyone else sees and publishes ours.
func (e *Engine) afterShareChange(ctx context.Context) {
	e.emit("shares", e.mustShares())
	announceCtx, cancel := context.WithTimeout(ctx, announceTimeout)
	defer cancel()
	e.announceShares(announceCtx)
}

// Mounts answers GET /api/mounts.
//
// Windows knows the mappings but not who owns them, so the owner and alias come
// from the announcements; a mapping whose share has since vanished is still
// listed, marked offline, because the user has to be able to unmap it.
func (e *Engine) Mounts() ([]httpapi.MountView, error) {
	ctx, cancel := context.WithTimeout(e.baseContext(), shareListTimeout)
	defer cancel()
	rows, err := e.shrMgr.Mounts(ctx)
	if err != nil {
		return nil, shareError(err)
	}
	online := e.onlineIDs()

	// A mapping on Windows is identified only by its UNC, so the announcements are
	// indexed by share id to recover who owns it and what the user called it.
	type mappingOwner struct {
		ownerID string
		row     advRow
		name    string
	}
	e.mu.RLock()
	byName := map[string]mappingOwner{}
	for ownerID, adv := range e.shares {
		for _, row := range adv.Shares {
			if row.Name != "" {
				byName[shareIDOf(row.Name)] = mappingOwner{ownerID: ownerID, row: row, name: adv.OwnerName}
			}
		}
	}
	e.mu.RUnlock()

	out := make([]httpapi.MountView, 0, len(rows))
	for _, m := range rows {
		view := httpapi.MountView{
			ShareID:   m.ShareID,
			Drive:     m.Drive,
			Connected: m.Connected,
			OwnerName: m.Hostname,
			Alias:     m.Alias,
		}
		if entry, ok := byName[m.ShareID]; ok {
			view.OwnerName = entry.name
			view.Alias = aliasOr(entry.row.Alias, entry.row.Path)
			view.Path = entry.row.Path
			view.Offline = !online[entry.ownerID]
		} else if !m.Connected {
			view.Offline = true
		}
		if view.OwnerName == "" {
			view.OwnerName = m.Hostname
		}
		if view.Alias == "" {
			view.Alias = m.ShareID
		}
		out = append(out, view)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Drive < out[j].Drive })
	return out, nil
}

// mustMounts is the list wrapped the way the mounts event carries it.
func (e *Engine) mustMounts() any {
	rows, err := e.Mounts()
	if err != nil || rows == nil {
		rows = []httpapi.MountView{}
	}
	return map[string]any{"mounts": rows}
}

// Mount maps a peer's folder onto a drive letter.
//
// The share name is the only identifier a mapping has on Windows, so an id is
// looked up in the announcements before it is assembled into a UNC, which is what
// stops a made-up id from pointing us at an arbitrary host. The id space is the
// generated name without its prefix, which is what the share package reports for
// a live mapping; the UNC itself needs the full name.
func (e *Engine) Mount(ctx context.Context, req httpapi.MountReq) (httpapi.MountView, error) {
	if e.stopped() {
		return httpapi.MountView{}, errStopped
	}
	if _, err := e.firstLink(); err != nil {
		return httpapi.MountView{}, err
	}
	ownerID, row, ok := e.findAdvertised(strings.TrimSpace(req.ShareID))
	if !ok {
		return httpapi.MountView{}, failf(404, "共享不存在或对方已停止共享")
	}
	addr, member, ok := e.peerAddress(ownerID)
	if !ok {
		return httpapi.MountView{}, failf(404, "共享所有者已不在房间内")
	}
	if !e.peerOnline(ownerID) {
		return httpapi.MountView{}, failf(409, "对方当前不在线，请稍后再试")
	}

	mounted, err := e.shrMgr.Mount(ctx, share.MountReq{
		ShareID:  shareIDOf(row.Name),
		Host:     addr,
		Share:    row.Name,
		Drive:    req.Drive,
		Alias:    aliasOr(row.Alias, row.Path),
		OwnerID:  ownerID,
		Hostname: firstNonEmpty(member.Hostname, member.DeviceName, ownerID),
	})
	if err != nil {
		return httpapi.MountView{}, shareError(err)
	}
	e.log.Info("peer share mapped", "drive", mounted.Drive, "owner", ownerID)
	e.emit("mounts", e.mustMounts())
	e.emit("shares", e.mustShares())
	return httpapi.MountView{
		ShareID:   mounted.ShareID,
		Drive:     mounted.Drive,
		Connected: mounted.Connected,
		OwnerName: firstNonEmpty(mounted.Alias, row.Alias),
		Alias:     aliasOr(row.Alias, row.Path),
		Path:      row.Path,
	}, nil
}

// Unmount releases one mapped drive.
func (e *Engine) Unmount(ctx context.Context, shareID string) error {
	if e.stopped() {
		return errStopped
	}
	if err := e.shrMgr.Unmount(ctx, strings.TrimSpace(shareID)); err != nil {
		return shareError(err)
	}
	e.emit("mounts", e.mustMounts())
	e.emit("shares", e.mustShares())
	return nil
}

// findAdvertised resolves a share id back to the member that publishes it.
//
// Both forms are accepted because the announcements carry the full SMB name while
// the API's ids carry the prefix-free one, and a caller can only ever hold one of
// the two.
func (e *Engine) findAdvertised(id string) (string, advRow, bool) {
	if id == "" {
		return "", advRow{}, false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for ownerID, adv := range e.shares {
		for _, row := range adv.Shares {
			if row.Name == id || shareIDOf(row.Name) == id {
				return ownerID, row, true
			}
		}
	}
	return "", advRow{}, false
}

// announceShares floods our current share list to the room.
//
// It runs on join, on every change to our exports, on a member coming online and
// once a minute besides. The repetition is the design: the server does not store
// share lists, so a member that missed our announcement while its tunnel was down
// would otherwise never learn our folders exist.
func (e *Engine) announceShares(ctx context.Context) {
	link, ok := e.currentLink()
	if !ok || link.ep == nil {
		return
	}
	local, err := e.shrMgr.Local(ctx)
	if err != nil {
		e.log.Debug("share announcement skipped", "err", err)
		return
	}
	adv := advertised{
		OwnerID:   e.selfIdentity(),
		OwnerName: e.nickname(),
		At:        time.Now(),
		Shares:    make([]advRow, 0, len(local)),
	}
	for _, s := range local {
		adv.Shares = append(adv.Shares, advRow{
			ID:         s.ID,
			Name:       s.Name,
			Alias:      s.Alias,
			Path:       s.Path,
			Readonly:   s.Readonly,
			BytesTotal: e.sizes.total(s.Path),
		})
	}
	body, err := json.Marshal(adv)
	if err != nil {
		e.log.Warn("share announcement could not be encoded", "err", err)
		return
	}
	if err := link.ep.BroadcastMessage(kindNotice, machinePrefix+string(body)); err != nil {
		e.log.Debug("share announcement not delivered", "err", err)
	}
	e.expireAnnouncements()
}

// expireAnnouncements drops the share lists of members who have stopped
// re-flooding, which is what a member that left the room looks like from here.
func (e *Engine) expireAnnouncements() {
	e.mu.Lock()
	for ownerID, adv := range e.shares {
		if adv.OwnerID != "" && time.Since(adv.At) > presenceTTL {
			delete(e.shares, ownerID)
		}
	}
	e.mu.Unlock()
}

// publishTransfers reports the files members currently hold open on our shares.
//
// Windows accounts bytes per session and not per file, so a row carries a name
// and a peer rather than a progress bar; an id that disappears from the list is
// re-sent as finished, which is how the frontend prunes it.
func (e *Engine) publishTransfers(ctx context.Context) {
	if _, ok := e.currentLink(); !ok {
		return
	}
	local, err := e.shrMgr.Local(ctx)
	if err != nil || len(local) == 0 {
		// Nobody can be reading us, so the whole poll is skipped rather than
		// starting a PowerShell run every interval on a machine that shares
		// nothing.
		return
	}
	files, err := e.shrMgr.OpenFiles(ctx)
	if err != nil {
		e.log.Debug("open file list failed", "err", err)
		return
	}

	open := map[string]bool{}
	perShare := map[string]map[string]bool{}
	for _, f := range files {
		id := transferID(f)
		open[id] = true
		name := shareNameOfPath(f.Path, local)
		if name != "" {
			if perShare[name] == nil {
				perShare[name] = map[string]bool{}
			}
			perShare[name][clientUser(f.Client)] = true
		}
		e.emit("transfer", map[string]any{
			"id":        id,
			"name":      filepath.Base(f.Path),
			"dir":       "up",
			"peer_name": clientUser(f.Client),
			"done":      int64(0),
			"total":     int64(0),
			"speed":     int64(0),
		})
	}

	e.mu.Lock()
	finished := make([]string, 0, len(e.activeTransfers))
	for id := range e.activeTransfers {
		if !open[id] {
			finished = append(finished, id)
		}
	}
	e.activeTransfers = open
	clients := map[string]int{}
	for name, users := range perShare {
		clients[name] = len(users)
	}
	e.shareClients = clients
	e.mu.Unlock()

	for _, id := range finished {
		e.emit("transfer", map[string]any{"id": id, "done": int64(1), "total": int64(1)})
	}
}

// transferID identifies one open handle stably across polls. The session id is
// recycled by Windows, so the pair of client and path is what stays unique.
func transferID(f share.OpenFile) string {
	return clientUser(f.Client) + "|" + f.Path
}

// shareIDOf turns a generated SMB name into the id the API uses for a share.
//
// It has to be the prefix-free form: that is what the share package reads back out
// of a mapped drive's UNC, so a peer's folder and a local one carry the same shape
// of id and the interface can match a mount row to the row it was mounted from.
func shareIDOf(smbName string) string {
	return strings.TrimPrefix(smbName, share.NamePrefix)
}

// clientUser trims a Windows client name to the part a person recognises.
func clientUser(raw string) string {
	if i := strings.LastIndexByte(raw, '\\'); i >= 0 {
		return raw[i+1:]
	}
	return raw
}

// shareNameOfPath finds which of our exports a file lives under, so a mount count
// is attributed to the right folder rather than to the machine.
func shareNameOfPath(path string, local []share.Share) string {
	best := ""
	bestLen := 0
	for _, s := range local {
		clean := filepath.Clean(s.Path)
		if len(clean) > bestLen && strings.HasPrefix(strings.ToLower(path), strings.ToLower(clean)+string(filepath.Separator)) {
			best, bestLen = s.Name, len(clean)
		}
	}
	return best
}

// onlineIDs is the set of members whose tunnel is up.
//
// The data plane is authoritative for a member it has met: only the handshake
// knows whether a path is live. A member it has not met yet is judged by the
// roster, because it is still reachable through the server's relay, and a share
// list that hid it would disagree with the mount call that succeeds.
func (e *Engine) onlineIDs() map[string]bool {
	out := map[string]bool{}
	e.mu.RLock()
	link := e.link
	self := e.selfID
	roster := make(map[string]signaling.Member, len(e.roster))
	for id, m := range e.roster {
		roster[id] = m
	}
	e.mu.RUnlock()

	if self != "" {
		out[self] = true
	}
	if link != nil && link.ep != nil {
		for _, p := range link.ep.Peers() {
			out[p.SessionID] = p.Online
		}
	}
	for id, m := range roster {
		if _, ok := out[id]; !ok {
			out[id] = m.Online
		}
	}
	return out
}

// peerOnline is the single-member form of onlineIDs.
func (e *Engine) peerOnline(memberID string) bool {
	return e.onlineIDs()[memberID]
}

// shareView maps one of our folders onto the API's row.
func shareView(s share.Share, ownerName, ownerID string) httpapi.ShareView {
	return httpapi.ShareView{
		ID:        s.ID,
		OwnerID:   ownerID,
		OwnerName: ownerName,
		Path:      s.Path,
		Alias:     s.Alias,
		Readonly:  s.Readonly,
		Online:    true,
	}
}

// aliasOr falls back to the folder's own name, which is what the interface shows
// when the user did not type an alias.
func aliasOr(alias, path string) string {
	if a := strings.TrimSpace(alias); a != "" {
		return a
	}
	return filepath.Base(path)
}

// shareError keeps the share package's Chinese phrases and chooses the status
// code each one deserves: "not found" is a 404, a busy drive is a conflict and a
// rejected path or alias is the user's input to fix. Anything else passes through
// untouched and is reported as a server error with its own text.
func shareError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return err
	}
	switch {
	case errors.Is(err, share.ErrShareNotFound), errors.Is(err, share.ErrMountNotFound):
		return failf(404, "%s", errText(err))
	case errors.Is(err, share.ErrDriveBusy), errors.Is(err, share.ErrTooManyShares):
		return failf(409, "%s", errText(err))
	case errors.Is(err, share.ErrPathNotFound), errors.Is(err, share.ErrNotDirectory),
		errors.Is(err, share.ErrBadAlias), errors.Is(err, share.ErrBadDrive),
		errors.Is(err, share.ErrPathOutsideVolume):
		return failf(400, "%s", errText(err))
	default:
		return err
	}
}

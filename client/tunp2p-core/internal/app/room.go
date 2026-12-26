package app

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"tunp2p/core/internal/config"
	"tunp2p/core/internal/dnsx"
	"tunp2p/core/internal/httpapi"
	"tunp2p/core/internal/netcore"
	"tunp2p/core/internal/share"
	"tunp2p/core/internal/signaling"
	"tunp2p/core/internal/stunx"
	"tunp2p/core/internal/sysinfo"
	"tunp2p/core/internal/tun"
)

// signallingTimeouts are inside the shell's own limits on purpose: a request the
// shell has already given up on is worse than one that fails cleanly, because it
// leaves the interface showing a spinner over a dead socket.
const (
	signalDialTimeout    = 8 * time.Second
	signalRequestTimeout = 20 * time.Second
	// discoveryTimeout bounds one STUN classification run. It is shorter than the
	// shell's room timeout so a room join never waits on a deaf UDP socket.
	discoveryTimeout = 12 * time.Second
	// stunProbeTimeout bounds one server's answer inside a classification run.
	stunProbeTimeout = 4 * time.Second
	// presenceTTL is how long a share announcement is believed before it is
	// dropped; announcements ride the same sixty second re-flood.
	presenceTTL = 3 * announceInterval
)

// useSignaling returns the client for one server, rebuilding it when the user
// points at another host.
//
// Rebuilding is the only option: signaling.Config fixes the server at
// construction, and a client that quietly kept dialling the old host while the
// settings page showed the new one would be worse than a reconnect.
func (e *Engine) useSignaling(ctx context.Context, server string) (*signaling.Client, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return nil, failf(400, "信令服务器地址不能为空")
	}
	e.mu.Lock()
	if e.sig != nil && e.sigHost == server {
		client := e.sig
		e.mu.Unlock()
		return client, nil
	}
	old := e.sig
	link := e.link
	e.mu.Unlock()

	if link != nil {
		return nil, failf(409, "切换服务器前请先离开当前房间")
	}
	e.closeLink(ctx)
	if old != nil {
		_ = old.Close()
	}

	e.cfgMu.Lock()
	scheme := e.cfg.SignalScheme
	deviceID := e.cfg.DeviceID
	autoReconnect := config.Bool(e.cfg.Net.AutoReconnect, true)
	heartbeat := time.Duration(e.cfg.Net.HeartbeatSeconds) * time.Second
	backoffMax := time.Duration(e.cfg.Net.ReconnectMaxSeconds) * time.Second
	retries := e.cfg.Net.ReconnectMaxTries
	e.cfgMu.Unlock()

	client := signaling.New(signaling.Config{
		Server:         server,
		Scheme:         scheme,
		DeviceID:       deviceID,
		DialTimeout:    signalDialTimeout,
		RequestTimeout: signalRequestTimeout,
		Heartbeat:      heartbeat,
		IdleTimeout:    3 * heartbeat,
		BackoffMin:     time.Second,
		BackoffMax:     backoffMax,
		MaxRetries:     retries,
		AutoReconnect:  autoReconnect,
		OnEvent:        e.pushSignaling,
		OnRelay:        e.relayFrame,
		OnTokenChanged: e.setToken,
	})
	client.Start(ctx)

	e.mu.Lock()
	e.sig = client
	e.sigHost = server
	e.mu.Unlock()
	return client, nil
}

// currentSignaling returns the live client or the phrase the login screen needs.
func (e *Engine) currentSignaling() (*signaling.Client, error) {
	e.mu.RLock()
	client := e.sig
	e.mu.RUnlock()
	if client == nil || client.MemberID() == "" {
		return nil, failf(401, "请先登录账号")
	}
	return client, nil
}

// setToken keeps the session token in memory only. It is never logged and never
// written to disk: the shell can log in again, a password file could be read by
// any process running as this user.
func (e *Engine) setToken(token string, expiresAt int64) {
	e.mu.Lock()
	e.token = token
	e.mu.Unlock()
	e.log.Debug("signalling token refreshed", "expires_at", expiresAt)
}

// Login authenticates against the signalling server and remembers the account.
func (e *Engine) Login(ctx context.Context, req httpapi.LoginReq) (httpapi.StatusView, error) {
	if e.stopped() {
		return httpapi.StatusView{}, errStopped
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		return httpapi.StatusView{}, failf(400, "用户名或密码不能为空")
	}
	server := req.Server
	if strings.TrimSpace(server) == "" {
		e.cfgMu.Lock()
		server = e.cfg.Server
		e.cfgMu.Unlock()
	}
	client, err := e.useSignaling(ctx, server)
	if err != nil {
		return httpapi.StatusView{}, err
	}

	e.setState(httpapi.StateStarting, "")
	ack, err := client.Login(ctx, username, req.Password, e.nickname())
	if err != nil {
		e.setState(httpapi.StateError, errText(err))
		return httpapi.StatusView{}, err
	}

	e.mu.Lock()
	e.selfID = ack.MemberID
	e.mu.Unlock()

	e.cfgMu.Lock()
	e.cfg.Server = server
	e.cfg.LastUsername = username
	if e.cfg.Nickname == "" {
		e.cfg.Nickname = ack.Nickname
	}
	saveErr := e.cfg.Save()
	e.cfgMu.Unlock()
	if saveErr != nil {
		e.log.Warn("could not persist the login", "err", saveErr)
	}

	e.setState(httpapi.StateDisconnected, "")
	e.log.Info("signed in", "member_id", ack.MemberID, "server", server)
	return e.Status()
}

// Logout leaves the room and drops the session.
//
// The token is cleared with the client: a stale token in memory would let a later
// call look authenticated to this process while the server no longer agrees.
func (e *Engine) Logout(ctx context.Context) error {
	if e.stopped() {
		return errStopped
	}
	e.mu.RLock()
	client := e.sig
	e.mu.RUnlock()
	if client != nil {
		if _, ok := e.currentLink(); ok {
			if err := client.LeaveRoom(ctx); err != nil && !errors.Is(err, signaling.ErrNotConnected) {
				e.log.Warn("leave during logout failed", "err", err)
			}
		}
	}
	e.closeLink(ctx)
	e.unmountAll(ctx)
	e.clearDNS(ctx)

	e.mu.Lock()
	e.token = ""
	e.selfID = ""
	e.roster = map[string]signaling.Member{}
	e.shares = map[string]advertised{}
	e.mu.Unlock()
	e.qual.Forget("")
	e.chat.reset()
	e.setState(httpapi.StateDisconnected, "")
	return nil
}

// CreateRoom hosts a new room and joins the tunnel it describes.
func (e *Engine) CreateRoom(ctx context.Context, req httpapi.CreateRoomReq) (httpapi.StatusView, error) {
	if e.stopped() {
		return httpapi.StatusView{}, errStopped
	}
	client, err := e.currentSignaling()
	if err != nil {
		return httpapi.StatusView{}, err
	}
	if _, ok := e.currentLink(); ok {
		return httpapi.StatusView{}, failf(409, "已经在一个房间里，请先离开")
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return httpapi.StatusView{}, failf(400, "房间名不能为空")
	}
	subnet, err := parseSubnet(req.Subnet)
	if err != nil {
		return httpapi.StatusView{}, failf(400, "网段格式不合法")
	}
	psk := req.PSK
	if psk == "" {
		// The server refuses an empty password and has no field to return a
		// generated one, so making it up here is the only way the room can be
		// joined by anybody else.
		psk, err = newPSK()
		if err != nil {
			return httpapi.StatusView{}, err
		}
	}
	allowRelay := true
	if req.AllowRelay != nil {
		allowRelay = *req.AllowRelay
	}
	maxMembers := req.MaxMembers
	if maxMembers <= 0 {
		maxMembers = 16
	}

	e.setState(httpapi.StateStarting, "")
	room, err := client.CreateRoom(ctx, signaling.RoomCreateReq{
		Name:         name,
		Subnet:       subnet.String(),
		PSK:          psk,
		MaxMembers:   maxMembers,
		AllowRelay:   allowRelay,
		Transport:    req.Transport,
		ReadonlyAddr: req.ReadonlyShare,
	})
	if err != nil {
		e.setState(httpapi.StateError, errText(err))
		return httpapi.StatusView{}, err
	}
	if err := e.enterRoom(ctx, room, psk); err != nil {
		return httpapi.StatusView{}, err
	}
	// The status object the shell receives still says punching: the answer to
	// whether the hole punching worked arrives as a status event, which is what
	// the contract describes.
	e.publishStatus()
	return e.Status()
}

// JoinRoom takes a seat in an existing room.
func (e *Engine) JoinRoom(ctx context.Context, req httpapi.JoinRoomReq) (httpapi.StatusView, error) {
	if e.stopped() {
		return httpapi.StatusView{}, errStopped
	}
	code := strings.ToUpper(strings.TrimSpace(req.Code))
	if !signaling.ValidInviteCode(code) {
		return httpapi.StatusView{}, failf(400, "邀请码格式不正确")
	}
	server := req.Endpoint
	if strings.TrimSpace(server) == "" {
		e.cfgMu.Lock()
		server = e.cfg.Server
		e.cfgMu.Unlock()
	}
	client, err := e.useSignaling(ctx, server)
	if err != nil {
		return httpapi.StatusView{}, err
	}
	if client.MemberID() == "" {
		return httpapi.StatusView{}, failf(401, "请先登录账号")
	}
	if _, ok := e.currentLink(); ok {
		return httpapi.StatusView{}, failf(409, "已经在一个房间里，请先离开")
	}
	if req.PSK == "" {
		return httpapi.StatusView{}, failf(400, "请输入房间口令")
	}

	nickname := strings.TrimSpace(req.Nickname)
	if nickname != "" {
		e.cfgMu.Lock()
		e.cfg.Nickname = nickname
		if err := e.cfg.Save(); err != nil {
			e.log.Warn("could not persist the nickname", "err", err)
		}
		e.cfgMu.Unlock()
	}

	e.setState(httpapi.StateStarting, "")
	room, err := client.JoinRoom(ctx, signaling.RoomJoinReq{
		Code:     code,
		PSK:      req.PSK,
		Nickname: nickname,
	})
	if err != nil {
		e.setState(httpapi.StateError, errText(err))
		return httpapi.StatusView{}, err
	}
	if err := e.enterRoom(ctx, room, req.PSK); err != nil {
		return httpapi.StatusView{}, err
	}
	e.publishStatus()
	return e.Status()
}

// LeaveRoom dismantles the tunnel and everything that depended on it.
func (e *Engine) LeaveRoom(ctx context.Context) error {
	if e.stopped() {
		return errStopped
	}
	e.mu.RLock()
	client := e.sig
	inRoom := e.link != nil
	e.mu.RUnlock()
	if inRoom && client != nil {
		if err := client.LeaveRoom(ctx); err != nil && !errors.Is(err, signaling.ErrNotConnected) {
			// The tunnel comes down anyway: a room the server already dissolved
			// must not keep the local adapter alive.
			e.log.Warn("leave failed", "err", err)
		}
	}
	e.closeLink(ctx)
	if err := e.shrMgr.DisableFirewall(ctx); err != nil {
		e.log.Warn("firewall rule removal failed", "err", err)
	}
	e.unmountAll(ctx)
	e.clearDNS(ctx)
	e.qual.Forget("")
	e.chat.reset()
	e.mu.Lock()
	e.shares = map[string]advertised{}
	e.mu.Unlock()
	e.setState(httpapi.StateDisconnected, "")
	e.emit("members", map[string]any{"members": []httpapi.MemberView{}})
	e.emit("shares", map[string]any{"shares": []httpapi.ShareView{}})
	e.emit("mounts", map[string]any{"mounts": []httpapi.MountView{}})
	return nil
}

// RotatePSK installs a new room password and rebuilds the tunnel on it.
//
// The password is part of every handshake, and netcore.SessionParams cannot be
// changed under a running endpoint, so rotation means a new endpoint: every peer
// re-handshakes, and a peer still holding the old password stops being reachable
// rather than continuing on a stale key.
func (e *Engine) RotatePSK(ctx context.Context) (string, error) {
	if e.stopped() {
		return "", errStopped
	}
	if _, ok := e.currentLink(); !ok {
		return "", ErrNotInRoom
	}
	client, err := e.currentSignaling()
	if err != nil {
		return "", err
	}
	psk, err := newPSK()
	if err != nil {
		return "", err
	}
	ack, err := client.RotatePSK(ctx, psk)
	if err != nil {
		return "", err
	}
	if err := e.rebuildLink(ctx, ack.PSK); err != nil {
		return "", err
	}
	e.log.Info("room password rotated", "generation", ack.PSKGeneration)
	return ack.PSK, nil
}

// currentLink returns the live tunnel.
func (e *Engine) currentLink() (*roomLink, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.link, e.link != nil
}

// enterRoom builds the tunnel for one room document.
func (e *Engine) enterRoom(ctx context.Context, room *signaling.Room, psk string) error {
	if room == nil {
		return errors.New("信令服务没有返回房间信息")
	}
	subnet, err := parseSubnet(room.Subnet)
	if err != nil {
		return failf(500, "房间网段不合法：%s", room.Subnet)
	}
	client, err := e.currentSignaling()
	if err != nil {
		return err
	}
	self := client.MemberID()
	e.mu.Lock()
	e.selfID = self
	e.mu.Unlock()

	members := append([]signaling.Member{}, room.Members...)
	virtualIP, err := ownAddress(subnet, members, self, room.OwnerID)
	if err != nil {
		return err
	}

	e.cfgMu.Lock()
	mtu := e.cfg.Net.MTU
	adapter := e.cfg.Adapter
	nc := e.cfg.Net
	e.cfgMu.Unlock()

	dev, note, err := e.openTun(ctx, tun.Options{
		Name:        adapter,
		Description: "TunP2P 虚拟网卡",
		Address:     virtualIP,
		Prefix:      subnet.Bits(),
		MTU:         mtu,
	})
	if err != nil {
		e.setState(httpapi.StateError, errText(err))
		return failf(500, "虚拟网卡创建失败: %v", err)
	}
	if note != "" {
		e.log.Warn("virtual adapter unavailable", "detail", note)
	}

	hook := &stunHook{}
	relay := &relayAdapter{engine: e}
	ep, err := netcore.New(netcore.Config{
		Static: e.identity.Keypair,
		Local: netcore.SessionParams{
			Static:    e.identity.Keypair,
			RoomID:    room.ID,
			RoomCode:  room.Code,
			VirtualIP: virtualIP,
			SessionID: e.selfIdentity(),
			Nickname:  e.nickname(),
			PSK:       pskBytes(psk),
		},
		Bind:             bindAddr(nc.UDPPort),
		Device:           dev,
		STUN:             hook,
		Relay:            relay,
		Heartbeat:        time.Duration(nc.HeartbeatSeconds) * time.Second,
		DeadAfter:        time.Duration(nc.DeadAfterSeconds) * time.Second,
		BackoffMin:       time.Second,
		BackoffMax:       time.Duration(nc.ReconnectMaxSeconds) * time.Second,
		MaxRetries:       nc.ReconnectMaxTries,
		AllowIPv6Direct:  config.Bool(nc.AllowIPv6Direct, true),
		AllowLAN:         config.Bool(nc.AllowLAN, true),
		AllowServerRelay: config.Bool(nc.AllowServerRelay, true),
		ProbeWindow:      time.Duration(nc.PunchTimeoutSeconds) * time.Second,
	})
	if err != nil {
		_ = dev.Close()
		e.setState(httpapi.StateError, errText(err))
		return failf(500, "数据面启动失败: %v", err)
	}
	hook.attach(stunx.NewClient(ep.PacketConn()))

	linkCtx, cancel := context.WithCancel(e.baseContext())
	link := &roomLink{
		ep:        ep,
		dev:       dev,
		hook:      hook,
		cancel:    cancel,
		done:      make(chan struct{}),
		room:      room,
		virtualIP: virtualIP,
		subnet:    subnet,
		psk:       psk,
		nickname:  e.nickname(),
		joinedAt:  time.Now(),
		tunNote:   note,
	}

	e.mu.Lock()
	e.link = link
	e.applyRosterLocked(members)
	e.mu.Unlock()

	ep.Start(linkCtx)
	go e.pumpEndpoint(link)
	go e.pumpDevice(linkCtx, link)

	e.setState(httpapi.StatePunching, "")
	e.emitToast("房间已就绪，正在打洞 "+room.Code, "info")

	if err := e.applyRoster(ctx, members); err != nil {
		e.log.Warn("roster could not reach the data plane", "err", err)
	}
	e.syncDNS(ctx)
	if err := e.armFirewall(ctx); err != nil {
		e.log.Warn("firewall scoping failed", "err", err)
		e.emitToast(err.Error(), "warn")
	}
	go e.discover(link)
	return nil
}

// rebuildLink swaps the password under a live room without changing membership.
func (e *Engine) rebuildLink(ctx context.Context, psk string) error {
	link, ok := e.currentLink()
	if !ok {
		return ErrNotInRoom
	}
	members := e.rosterMembers()
	room := link.room
	e.closeLink(ctx)
	if err := e.enterRoom(ctx, room, psk); err != nil {
		return err
	}
	e.mu.Lock()
	e.applyRosterLocked(members)
	e.mu.Unlock()
	return nil
}

// closeLink stops one tunnel and everything reading from it.
func (e *Engine) closeLink(ctx context.Context) {
	e.mu.Lock()
	link := e.link
	e.link = nil
	e.mu.Unlock()
	if link == nil {
		return
	}
	close(link.done)
	if link.cancel != nil {
		link.cancel()
	}
	if link.ep != nil {
		_ = link.ep.Close()
	}
	if link.dev != nil {
		_ = link.dev.Close()
	}
	e.mu.Lock()
	e.shareClients = map[string]int{}
	e.activeTransfers = map[string]bool{}
	e.mu.Unlock()
	e.clearDNS(ctx)
}

// applyRosterLocked replaces the member table; the caller holds e.mu.
func (e *Engine) applyRosterLocked(members []signaling.Member) {
	roster := make(map[string]signaling.Member, len(members))
	for _, m := range members {
		if m.MemberID == "" {
			continue
		}
		roster[m.MemberID] = m
	}
	e.roster = roster
}

// applyRoster pushes a member list into the data plane and publishes it.
func (e *Engine) applyRoster(ctx context.Context, members []signaling.Member) error {
	e.mu.Lock()
	e.applyRosterLocked(members)
	link := e.link
	e.mu.Unlock()

	if link != nil && link.ep != nil {
		infos := make([]netcore.PeerInfo, 0, len(members))
		self := e.selfIdentity()
		for _, m := range members {
			if m.MemberID == "" || m.MemberID == self {
				continue
			}
			info, err := peerInfo(m)
			if err != nil {
				e.log.Warn("member is not usable", "member_id", m.MemberID, "err", err)
				continue
			}
			infos = append(infos, info)
		}
		if err := link.ep.SetRoster(infos); err != nil {
			return err
		}
	}
	e.syncDNS(ctx)
	e.emitMembers()
	e.publishStatus()
	return nil
}

// rosterMembers copies the current member table.
func (e *Engine) rosterMembers() []signaling.Member {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]signaling.Member, 0, len(e.roster))
	for _, m := range e.roster {
		out = append(out, m)
	}
	return out
}

// selfIdentity is our member id, which signalling assigned at login.
func (e *Engine) selfIdentity() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.selfID
}

// discover classifies the NAT and tells the server what it found.
//
// Presence has to be reported after the probe rather than before: a member's
// reflexive address is the candidate every other member punches towards, and a
// roster published without it leaves the room with only relay routes.
func (e *Engine) discover(link *roomLink) {
	ctx, cancel := context.WithTimeout(e.baseContext(), discoveryTimeout)
	defer cancel()

	e.cfgMu.Lock()
	servers := append([]string(nil), e.cfg.Net.STUNServers...)
	e.cfgMu.Unlock()

	report := link.hook.classify(ctx, servers)
	if report == nil {
		e.log.Warn("stun discovery did not complete")
		return
	}
	e.mu.Lock()
	if e.link == link {
		link.stun = report
	}
	e.mu.Unlock()

	req, err := e.presenceRequest(ctx, report)
	if err != nil {
		e.log.Warn("presence could not be described", "err", err)
		return
	}
	e.mu.RLock()
	client := e.sig
	e.mu.RUnlock()
	if client == nil {
		return
	}
	if err := client.Presence(ctx, req); err != nil {
		e.log.Warn("presence report failed", "err", err)
		return
	}
	// Our own report is now in the server's copy of the roster; fetching it back
	// is what gives every other member our address.
	if fresh, err := client.Roster(ctx); err == nil && len(fresh) > 0 {
		applyCtx, cancelApply := context.WithTimeout(e.baseContext(), 5*time.Second)
		defer cancelApply()
		if err := e.applyRoster(applyCtx, fresh); err != nil {
			e.log.Warn("roster refresh failed", "err", err)
		}
	}
	e.announceShares(e.baseContext())
}

// refreshPresence re-reports the local addresses when they may have changed, which
// is what a member on a laptop that switched Wi-Fi needs.
func (e *Engine) refreshPresence(ctx context.Context) {
	link, ok := e.currentLink()
	if !ok || link.hook == nil {
		return
	}
	if link.stun == nil {
		go e.discover(link)
		return
	}
	e.mu.RLock()
	client := e.sig
	e.mu.RUnlock()
	if client == nil {
		return
	}
	req, err := e.presenceRequest(ctx, link.stun)
	if err != nil {
		return
	}
	if err := client.Presence(ctx, req); err != nil {
		e.log.Debug("presence refresh failed", "err", err)
	}
}

// presenceRequest describes this machine to the server.
func (e *Engine) presenceRequest(ctx context.Context, report *stunx.Report) (signaling.PresenceReq, error) {
	e.cfgMu.Lock()
	adapter := e.cfg.Adapter
	deviceName := e.cfg.DeviceName
	e.cfgMu.Unlock()

	req := signaling.PresenceReq{
		Nickname:   e.nickname(),
		DeviceName: deviceName,
		Hostname:   hostname(),
		OS:         osDescription(),
		StaticPub:  signaling.EncodeKey(e.identity.Keypair.Public),
	}
	if addrs, err := sysinfo.UnicastAddresses(adapter); err == nil {
		for _, a := range addrs {
			req.LocalAddrs = append(req.LocalAddrs, a.String())
		}
	} else {
		e.log.Debug("local addresses unavailable", "err", err)
	}
	if report != nil {
		if report.PublicIPv4 != "" {
			req.PublicV4 = report.PublicIPv4
		}
		if report.PublicIPv6 != "" {
			req.PublicV6 = report.PublicIPv6
		}
		req.NATType = report.NATType
	}
	return req, nil
}

// pushSignaling hands a server event to the consumer goroutine without ever
// blocking the read loop, which is the one thing a signalling client must not do.
func (e *Engine) pushSignaling(ev signaling.Event) {
	select {
	case e.sigIn <- ev:
	default:
		e.log.Warn("signalling event queue full", "kind", ev.Kind)
	}
}

// relayFrame delivers a frame that arrived through the server.
//
// It runs inline on the signalling read goroutine, so it takes only a read lock
// and copies the bytes; a relay that queued would reorder the tunnel's traffic.
func (e *Engine) relayFrame(from string, frame []byte) {
	e.mu.RLock()
	link := e.link
	e.mu.RUnlock()
	if link == nil || link.ep == nil {
		return
	}
	link.ep.HandleRelayed(from, frame)
}

// consumeSignaling is the single place server pushes change engine state.
func (e *Engine) consumeSignaling(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-e.sigIn:
			if !ok {
				return
			}
			e.handleSignaling(ev)
		}
	}
}

func (e *Engine) handleSignaling(ev signaling.Event) {
	ctx, cancel := context.WithTimeout(e.baseContext(), 10*time.Second)
	defer cancel()

	switch ev.Kind {
	case signaling.EventConnected:
		// The tunnel outlives a signalling blip, so a reconnect only has to
		// re-read the member list the server kept changing while we were away.
		if _, ok := e.currentLink(); !ok {
			return
		}
		client, err := e.currentSignaling()
		if err != nil {
			return
		}
		if room := client.Room(); room != nil {
			if err := e.applyRoster(ctx, room.Members); err != nil {
				e.log.Warn("roster reapply failed", "err", err)
			}
			e.announceShares(ctx)
			return
		}
		if members, err := client.Roster(ctx); err == nil && len(members) > 0 {
			_ = e.applyRoster(ctx, members)
		}

	case signaling.EventRoster, signaling.EventRoomSync:
		members := ev.Members
		if len(members) == 0 && ev.Room != nil {
			members = ev.Room.Members
		}
		if len(members) > 0 {
			if err := e.applyRoster(ctx, members); err != nil {
				e.log.Warn("roster update failed", "err", err)
			}
		}

	case signaling.EventMemberUpdate:
		if ev.Member == nil {
			return
		}
		e.mu.Lock()
		e.roster[ev.Member.MemberID] = *ev.Member
		link := e.link
		members := make([]signaling.Member, 0, len(e.roster))
		for _, m := range e.roster {
			members = append(members, m)
		}
		e.mu.Unlock()
		if link != nil && link.ep != nil {
			if err := e.applyRoster(ctx, members); err != nil {
				e.log.Warn("member update failed", "err", err)
			}
			return
		}
		e.emitMembers()

	case signaling.EventPSKUpdated:
		if ev.PSK == nil {
			return
		}
		if err := e.rebuildLink(ctx, ev.PSK.PSK); err != nil {
			e.log.Warn("password rotation failed", "err", err)
			e.emitToast("房间口令已更新，但重建隧道失败："+errText(err), "error")
			return
		}
		e.chat.addSystem("房间口令已更新，连接已重新建立")
		e.emitToast("房间口令已更新", "info")

	case signaling.EventKicked:
		reason := ""
		if ev.Kick != nil {
			reason = ev.Kick.Reason
		}
		e.forfeitRoom(ctx, "你已被移出房间", reason)

	case signaling.EventRoomClosed:
		reason := ""
		if ev.Closed != nil {
			reason = ev.Closed.Reason
		}
		e.forfeitRoom(ctx, "房间已解散", reason)

	case signaling.EventDisconnected:
		if ev.Err != nil {
			e.log.Warn("signalling disconnected", "err", ev.Err)
		}

	case signaling.EventError:
		if ev.Err != nil {
			e.log.Warn("signalling error", "err", ev.Err)
		}
	}
}

// forfeitRoom is what happens when the server ends our seat from the other side:
// the tunnel comes down, and the interface is told why.
func (e *Engine) forfeitRoom(ctx context.Context, headline, reason string) {
	wasInRoom := false
	e.mu.RLock()
	wasInRoom = e.link != nil
	e.mu.RUnlock()

	e.closeLink(ctx)
	_ = e.shrMgr.DisableFirewall(ctx)
	e.unmountAll(ctx)
	e.mu.Lock()
	e.shares = map[string]advertised{}
	e.roster = map[string]signaling.Member{}
	e.mu.Unlock()
	e.qual.Forget("")
	e.setState(httpapi.StateDisconnected, reason)

	text := headline
	if reason != "" {
		text = headline + "：" + reason
	}
	e.chat.addSystem(text)
	e.emitToast(text, "warn")
	e.emit("room", e.mustStatus())
	e.emit("members", map[string]any{"members": []httpapi.MemberView{}})
	e.emit("shares", map[string]any{"shares": []httpapi.ShareView{}})
	e.emit("mounts", map[string]any{"mounts": []httpapi.MountView{}})
	if wasInRoom {
		e.log.Info("room lost", "reason", headline)
	}
}

// armFirewall scopes SMB to the virtual adapter, which is requirement 8's
// condition for a share being open to Everyone at all.
func (e *Engine) armFirewall(ctx context.Context) error {
	e.cfgMu.Lock()
	auto := config.Bool(e.cfg.Sharing.AutoFirewall, true)
	e.cfgMu.Unlock()
	if !auto {
		return nil
	}
	local, err := e.shrMgr.Local(ctx)
	if err != nil {
		return err
	}
	if len(local) == 0 {
		return nil
	}
	return e.shrMgr.EnableFirewall(ctx)
}

// Kick, Ban and SetRole are the owner's tools; all three publish the member list
// and a system line, which is what the frontend's two panels refresh on.
func (e *Engine) Kick(ctx context.Context, id, reason string) error {
	client, err := e.currentSignaling()
	if err != nil {
		return err
	}
	if err := client.Kick(ctx, id, reason); err != nil {
		return err
	}
	e.afterMemberChange(ctx, fmt.Sprintf("成员 %s 已被移出房间", id))
	return nil
}

func (e *Engine) Ban(ctx context.Context, id string, permanent bool) error {
	client, err := e.currentSignaling()
	if err != nil {
		return err
	}
	if err := client.Ban(ctx, id, permanent, ""); err != nil {
		return err
	}
	verb := "已被临时移出"
	if permanent {
		verb = "已被永久拉黑"
	}
	e.afterMemberChange(ctx, fmt.Sprintf("成员 %s %s", id, verb))
	return nil
}

func (e *Engine) SetRole(ctx context.Context, id, role string) error {
	if role != signaling.RoleAdmin && role != signaling.RoleMember {
		return failf(400, "角色只能是 admin 或 member")
	}
	client, err := e.currentSignaling()
	if err != nil {
		return err
	}
	if err := client.SetRole(ctx, id, role); err != nil {
		return err
	}
	e.afterMemberChange(ctx, fmt.Sprintf("成员 %s 的角色已改为 %s", id, role))
	return nil
}

// afterMemberChange re-reads the authoritative list and announces the change.
func (e *Engine) afterMemberChange(ctx context.Context, note string) {
	client, err := e.currentSignaling()
	if err != nil {
		return
	}
	members, err := client.Roster(ctx)
	if err != nil {
		e.log.Warn("member list could not be re-read", "err", err)
		members = e.rosterMembers()
	}
	if err := e.applyRoster(ctx, members); err != nil {
		e.log.Warn("roster refresh failed", "err", err)
	}
	e.chat.addSystem(note)
	e.announceShares(ctx)
}

// pumpEndpoint forwards one tunnel's events into the engine's queue.
func (e *Engine) pumpEndpoint(link *roomLink) {
	for {
		select {
		case <-link.done:
			return
		case <-e.baseContext().Done():
			return
		case ev, ok := <-link.ep.Events():
			if !ok {
				return
			}
			select {
			case e.netIn <- ev:
			default:
				e.log.Debug("data plane event dropped", "kind", ev.Kind)
			}
		}
	}
}

// consumeNetwork is the single writer of peer state.
func (e *Engine) consumeNetwork(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-e.netIn:
			if !ok {
				return
			}
			e.handleNetwork(ev)
		}
	}
}

func (e *Engine) handleNetwork(ev netcore.Event) {
	switch ev.Kind {
	case netcore.EventPeerOnline:
		e.observeQuality()
		e.emitMembers()
		e.publishStatus()
		e.rememberPeerRoute(ev.Peer)
	case netcore.EventPeerOffline:
		e.observeQuality()
		e.emitMembers()
		e.publishStatus()
	case netcore.EventPathChange:
		e.observeQuality()
		e.emitMembers()
		e.publishStatus()
	case netcore.EventGiveUp:
		nick := ev.Peer.Nickname
		if nick == "" {
			nick = ev.Peer.SessionID
		}
		e.emitToast("无法与 "+nick+" 建立直连，将尝试中继", "warn")
		e.publishStatus()
	case netcore.EventMessage:
		e.receiveMessage(ev)
	}
}

// receiveMessage turns one data-plane payload into a chat line, a share
// announcement, or a system notice.
func (e *Engine) receiveMessage(ev netcore.Event) {
	// Our own broadcast comes back through deliverLocal with no peer attached;
	// the sender already has the line in its history.
	if ev.Peer.SessionID == "" {
		return
	}
	switch ev.MsgKind {
	case kindChat:
		e.chat.add(ev.Peer.SessionID, ev.Peer.Nickname, ev.Text)
		e.emit("chat", e.chat.last())
	case kindNotice:
		if strings.HasPrefix(ev.Text, machinePrefix) {
			e.acceptAnnouncement(ev.Peer.SessionID, ev.Peer.Nickname, ev.Text)
			return
		}
		e.chat.addSystem(ev.Text)
		e.emit("chat", e.chat.last())
	default:
		e.log.Debug("unknown message kind", "kind", ev.MsgKind)
	}
}

// rememberPeerRoute marks the roster row of a peer whose tunnel just came up, so
// the shares page shows its folders as available before the next roster refresh.
func (e *Engine) rememberPeerRoute(p netcore.Snapshot) {
	if p.SessionID == "" {
		return
	}
	e.mu.Lock()
	if m, ok := e.roster[p.SessionID]; ok && m.TunIP == p.TunIP {
		m.Online = true
		e.roster[p.SessionID] = m
	}
	e.mu.Unlock()
}

// acceptAnnouncement stores one member's share list.
func (e *Engine) acceptAnnouncement(ownerID, ownerName, text string) {
	var payload advertised
	body := strings.TrimPrefix(text, machinePrefix)
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		e.log.Debug("share announcement could not be parsed", "err", err)
		return
	}
	if ownerName != "" {
		payload.OwnerName = ownerName
	}
	payload.OwnerID = ownerID
	payload.At = time.Now()
	e.mu.Lock()
	e.shares[ownerID] = payload
	e.mu.Unlock()
	e.emit("shares", e.mustShares())
}

// peerInfo maps a signalling roster row onto a data-plane peer.
//
// Everything here is untrusted text from another machine; the handshake is what
// decides whether it is true, so a value that will not parse drops the member
// rather than failing the whole roster.
func peerInfo(m signaling.Member) (netcore.PeerInfo, error) {
	key, err := m.StaticKey()
	if err != nil {
		return netcore.PeerInfo{}, fmt.Errorf("成员 %s 的公钥无法解析: %w", m.MemberID, err)
	}
	info := netcore.PeerInfo{
		SessionID:  m.MemberID,
		Nickname:   m.Nickname,
		Hostname:   m.Hostname,
		DeviceName: m.DeviceName,
		Role:       m.Role,
		StaticPub:  key,
	}
	if m.TunIP != "" {
		if addr, err := netip.ParseAddr(m.TunIP); err == nil {
			info.VirtualIP = addr
		}
	}
	for _, raw := range m.LocalAddrs {
		if addr, err := netip.ParseAddr(raw); err == nil {
			info.LocalAdders = append(info.LocalAdders, addr)
		}
	}
	if ap, ok := parseAddrPort(m.PublicV4); ok {
		info.PublicV4 = ap
	}
	if ap, ok := parseAddrPort(m.PublicV6); ok {
		info.PublicV6 = ap
	}
	return info, nil
}

// parseAddrPort accepts "1.2.3.4:5678" and a bare address, because the server may
// have observed either.
func parseAddrPort(raw string) (netip.AddrPort, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.AddrPort{}, false
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap, true
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return netip.AddrPortFrom(addr, 0), true
	}
	return netip.AddrPort{}, false
}

// ownAddress finds the address the server allocated to us.
func ownAddress(subnet netip.Prefix, members []signaling.Member, selfID, ownerID string) (netip.Addr, error) {
	for _, m := range members {
		if m.MemberID != selfID {
			continue
		}
		if addr, err := netip.ParseAddr(m.TunIP); err == nil && subnet.Contains(addr) {
			return addr, nil
		}
	}
	// A server that left our row without an address still means the room exists;
	// the owner takes the first host address and everyone else counts up from the
	// position they hold in the list.
	for i, m := range members {
		if m.MemberID == selfID {
			host := 1
			if selfID != ownerID {
				host = i + 1
			}
			return firstAddr(subnet, host), nil
		}
	}
	return netip.Addr{}, errors.New("房间里没有本机成员记录")
}

// firstAddr is the n-th host address of a subnet, which is how requirement 6's
// owner-at-.1 rule is expressed.
func firstAddr(subnet netip.Prefix, n int) netip.Addr {
	base := subnet.Masked().Addr()
	if !base.Is4() {
		return base
	}
	if n < 1 {
		n = 1
	}
	b := base.As4()
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], binary.BigEndian.Uint32(b[:])+uint32(n))
	return netip.AddrFrom4(out)
}

// parseSubnet accepts a CIDR prefix or a bare network address, which is what the
// settings page can produce.
func parseSubnet(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, errors.New("网段不能为空")
	}
	if !strings.Contains(raw, "/") {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(addr, 24), nil
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, errors.New("暂只支持 IPv4 网段")
	}
	return prefix.Masked(), nil
}

// rosterDNSEntries turns the live roster into hosts entries, skipping members
// without a usable tunnel IP or hostname. syncDNS and the one-click hosts fix
// both publish exactly this set, so they can never disagree about the content.
func (e *Engine) rosterDNSEntries() []dnsx.Entry {
	e.mu.RLock()
	members := make([]signaling.Member, 0, len(e.roster))
	for _, m := range e.roster {
		members = append(members, m)
	}
	e.mu.RUnlock()

	entries := make([]dnsx.Entry, 0, len(members))
	for _, m := range members {
		addr, err := netip.ParseAddr(m.TunIP)
		if err != nil || !addr.IsValid() {
			continue
		}
		name, err := e.dns.Hostname(firstNonEmpty(m.Hostname, m.DeviceName, m.Nickname))
		if err != nil {
			continue
		}
		entries = append(entries, dnsx.Entry{IP: addr, Name: name})
	}
	return entries
}

// syncDNS publishes the roster's names into the hosts file.
func (e *Engine) syncDNS(ctx context.Context) {
	e.cfgMu.Lock()
	enabled := config.Bool(e.cfg.DNS.Enabled, true)
	e.cfgMu.Unlock()
	if !enabled {
		if _, err := e.dns.Clear(ctx); err != nil {
			e.log.Debug("hosts block removal failed", "err", err)
		}
		return
	}
	entries := e.rosterDNSEntries()
	published, err := e.dns.Sync(ctx, entries)
	if err != nil {
		e.log.Warn("hosts file update failed", "err", err)
		e.emitToast("虚拟域名写入失败："+errText(err), "warn")
		return
	}
	if published < len(entries) {
		e.log.Info("some names could not be published", "published", published, "wanted", len(entries))
	}
}

// clearDNS removes our block, which leaving a room and exiting both do.
func (e *Engine) clearDNS(ctx context.Context) {
	if _, err := e.dns.Clear(ctx); err != nil {
		e.log.Debug("hosts block cleanup failed", "err", err)
	}
}

// unmountAll drops every mapped drive, which is what keeps a stale letter pointing
// at a machine that is no longer in the room.
func (e *Engine) unmountAll(ctx context.Context) {
	mounts, err := e.shrMgr.Mounts(ctx)
	if err != nil {
		e.log.Debug("mapping list failed", "err", err)
		return
	}
	for _, m := range mounts {
		if err := e.shrMgr.Unmount(ctx, m.ShareID); err != nil && !errors.Is(err, share.ErrMountNotFound) {
			e.log.Warn("unmount failed", "drive", m.Drive, "err", err)
		}
	}
}

// relayAdapter is the one method netcore wants that the signalling client spells
// differently.
type relayAdapter struct{ engine *Engine }

func (r *relayAdapter) Send(toSessionID string, frame []byte) error {
	r.engine.mu.RLock()
	client := r.engine.sig
	r.engine.mu.RUnlock()
	if client == nil {
		return netcore.ErrNotConnected
	}
	return client.SendRelay(toSessionID, frame)
}

func (r *relayAdapter) Available() bool {
	r.engine.mu.RLock()
	defer r.engine.mu.RUnlock()
	return r.engine.sig != nil && r.engine.sig.Available()
}

// stunHook is the STUN dispatcher the data plane is built with.
//
// The STUN client cannot exist before the endpoint because it must share the
// socket the endpoint binds, so the config gets this indirection instead and the
// real client is attached a moment later.
type stunHook struct {
	mu sync.Mutex
	c  *stunx.Client
}

func (h *stunHook) attach(c *stunx.Client) {
	h.mu.Lock()
	h.c = c
	h.mu.Unlock()
}

func (h *stunHook) HandlePacket(from net.Addr, b []byte) bool {
	h.mu.Lock()
	c := h.c
	h.mu.Unlock()
	if c == nil {
		return false
	}
	return c.HandlePacket(from, b)
}

func (h *stunHook) classify(ctx context.Context, servers []string) *stunx.Report {
	h.mu.Lock()
	c := h.c
	h.mu.Unlock()
	if c == nil {
		return nil
	}
	return c.Classify(ctx, servers, stunProbeTimeout)
}

// pumpDevice moves packets the local stack wants to send into the tunnel.
//
// The data plane only writes to the adapter; reading it is this layer's job, and
// a packet for a peer that is still punching is dropped by netcore rather than
// queued, which is what the guest stack's own retransmission expects.
func (e *Engine) pumpDevice(ctx context.Context, link *roomLink) {
	if link.dev == nil {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		pkt, err := link.dev.Read()
		if err != nil {
			if errors.Is(err, tun.ErrClosed) || ctx.Err() != nil {
				return
			}
			// A device that keeps failing would spin; the tunnel is either closed
			// shortly or the next read succeeds.
			e.log.Debug("tun read failed", "err", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if link.ep == nil {
			return
		}
		if err := link.ep.SendIP(pkt); err != nil && !errors.Is(err, netcore.ErrNotConnected) && !errors.Is(err, netcore.ErrUnknownPeer) {
			e.log.Debug("tun packet could not be sent", "err", err)
		}
	}
}

// hostnames and OS descriptions are read once: they do not change while the
// process lives, and /api/status is polled every second.
var (
	hostNameOnce sync.Once
	hostNameVal  string
)

func hostname() string {
	hostNameOnce.Do(func() {
		name, err := os.Hostname()
		if err != nil {
			name = "tunp2p-node"
		}
		hostNameVal = name
	})
	return hostNameVal
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// errText renders an error for a status field without ever touching a token.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

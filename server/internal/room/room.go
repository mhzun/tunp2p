package room

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunp2p/server/internal/db"
)

var (
	ErrNotFound      = errors.New("room not found")
	ErrRoomFull      = errors.New("room is full")
	ErrAlreadyInRoom = errors.New("already in a room")
	ErrTooManyRooms  = errors.New("server room limit reached")
	ErrNotMember     = errors.New("user is not in this room")
)

const (
	codeChars  = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // 6 chars, no look-alikes
	codeLength = 6
	maxOctet   = 254 // 10.0.0.2 .. 10.0.0.254
)

// Peer is the connection abstraction the room layer pushes events through;
// implemented by signal.Client.
type Peer interface {
	UserID() int64
	Enqueue(msgType string, data any)
	Disconnect(msgType string, data any)
}

// namer lets the room layer record usernames without importing signal.
type namer interface {
	Username() string
}

func peerName(p Peer) string {
	if n, ok := p.(namer); ok {
		return n.Username()
	}
	return fmt.Sprintf("user-%d", p.UserID())
}

type Member struct {
	Peer      Peer
	UserID    int64
	Username  string
	VirtualIP string
	IsAdmin   bool
	JoinedAt  time.Time
}

type MemberInfo struct {
	UserID    int64     `json:"user_id"`
	Username  string    `json:"username"`
	VirtualIP string    `json:"virtual_ip"`
	IsAdmin   bool      `json:"is_admin"`
	JoinedAt  time.Time `json:"joined_at"`
}

type Info struct {
	Code      string       `json:"code"`
	Name      string       `json:"name"`
	OwnerID   int64        `json:"owner_id"`
	OwnerName string       `json:"owner_name"`
	CreatedAt time.Time    `json:"created_at"`
	Members   []MemberInfo `json:"members"`
}

type Room struct {
	Code      string
	Name      string
	OwnerID   int64
	CreatedAt time.Time

	mu        sync.Mutex
	members   map[int64]*Member
	nextOctet int // owner is always 10.0.0.1; joiners get 10.0.0.<nextOctet>
}

func (r *Room) infoLocked() Info {
	out := Info{
		Code:      r.Code,
		Name:      r.Name,
		OwnerID:   r.OwnerID,
		CreatedAt: r.CreatedAt,
		Members:   make([]MemberInfo, 0, len(r.members)),
	}
	for _, m := range r.members {
		if m.UserID == r.OwnerID {
			out.OwnerName = m.Username
		}
		out.Members = append(out.Members, MemberInfo{
			UserID: m.UserID, Username: m.Username, VirtualIP: m.VirtualIP,
			IsAdmin: m.IsAdmin, JoinedAt: m.JoinedAt,
		})
	}
	sort.Slice(out.Members, func(i, j int) bool { return out.Members[i].UserID < out.Members[j].UserID })
	return out
}

func (r *Room) Info() Info {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.infoLocked()
}

// Each visits a snapshot of the current members outside the room lock.
func (r *Room) Each(fn func(*Member)) {
	r.mu.Lock()
	snapshot := make([]*Member, 0, len(r.members))
	for _, m := range r.members {
		snapshot = append(snapshot, m)
	}
	r.mu.Unlock()
	for _, m := range snapshot {
		fn(m)
	}
}

func (r *Room) Member(userID int64) *Member {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.members[userID]
}

func (r *Room) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.members)
}

// Manager keeps live rooms in memory; rooms/room_members tables mirror state
// for admins. Live connections cannot survive restarts, so Reset truncates.
type Manager struct {
	d        *db.DB
	mu       sync.RWMutex
	rooms    map[string]*Room
	byUser   map[int64]string
	maxRooms atomic.Int64
}

func NewManager(d *db.DB, maxRooms int64) *Manager {
	m := &Manager{d: d, rooms: make(map[string]*Room), byUser: make(map[int64]string)}
	m.maxRooms.Store(maxRooms)
	return m
}

func (m *Manager) SetMaxRooms(n int64) { m.maxRooms.Store(n) }
func (m *Manager) MaxRooms() int64     { return m.maxRooms.Load() }

// Reset clears persisted live-room state on startup.
func (m *Manager) Reset(ctx context.Context) error {
	if _, err := m.d.ExecContext(ctx, `DELETE FROM room_members`); err != nil {
		return err
	}
	_, err := m.d.ExecContext(ctx, `DELETE FROM rooms`)
	return err
}

func generateCode() (string, error) {
	var sb strings.Builder
	for i := 0; i < codeLength; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(codeChars))))
		if err != nil {
			return "", err
		}
		sb.WriteByte(codeChars[n.Int64()])
	}
	return sb.String(), nil
}

func (m *Manager) Create(ctx context.Context, p Peer, name string) (*Room, *Member, error) {
	ownerID := p.UserID()

	m.mu.Lock()
	if int64(len(m.rooms)) >= m.maxRooms.Load() {
		m.mu.Unlock()
		return nil, nil, ErrTooManyRooms
	}
	if _, dup := m.byUser[ownerID]; dup {
		m.mu.Unlock()
		return nil, nil, ErrAlreadyInRoom
	}
	var code string
	for attempt := 0; attempt < 8; attempt++ {
		c, err := generateCode()
		if err != nil {
			m.mu.Unlock()
			return nil, nil, err
		}
		if _, exists := m.rooms[c]; !exists {
			code = c
			break
		}
	}
	if code == "" {
		m.mu.Unlock()
		return nil, nil, errors.New("failed to allocate room code")
	}
	m.mu.Unlock()

	now := time.Now().UTC()
	res, err := m.d.ExecContext(ctx,
		`INSERT INTO rooms (code, name, owner_id, owner_name, created_at) VALUES (?, ?, ?, ?, ?)`,
		code, name, ownerID, peerName(p), now)
	if err != nil {
		return nil, nil, err
	}
	roomRowID, err := res.LastInsertId()
	if err != nil {
		return nil, nil, err
	}

	r := &Room{Code: code, Name: name, OwnerID: ownerID, CreatedAt: now,
		members: map[int64]*Member{}, nextOctet: 2}
	owner := &Member{Peer: p, UserID: ownerID, Username: peerName(p), VirtualIP: "10.0.0.1", IsAdmin: true, JoinedAt: now}
	r.members[ownerID] = owner

	m.mu.Lock()
	if _, exists := m.rooms[code]; exists {
		m.mu.Unlock()
		return nil, nil, errors.New("room code collision")
	}
	if _, dup := m.byUser[ownerID]; dup {
		m.mu.Unlock()
		return nil, nil, ErrAlreadyInRoom
	}
	m.rooms[code] = r
	m.byUser[ownerID] = code
	m.mu.Unlock()

	if _, err := m.d.ExecContext(ctx,
		`INSERT INTO room_members (room_id, user_id, username, virtual_ip, is_admin, joined_at) VALUES (?, ?, ?, ?, 1, ?)`,
		roomRowID, ownerID, owner.Username, owner.VirtualIP, now); err != nil {
		return nil, nil, err
	}
	return r, owner, nil
}

func (m *Manager) Join(ctx context.Context, code string, p Peer) (*Room, *Member, error) {
	userID := p.UserID()
	now := time.Now().UTC()

	m.mu.Lock()
	if _, dup := m.byUser[userID]; dup {
		m.mu.Unlock()
		return nil, nil, ErrAlreadyInRoom
	}
	r := m.rooms[code]
	m.mu.Unlock()
	if r == nil {
		return nil, nil, ErrNotFound
	}

	r.mu.Lock()
	if r.nextOctet > maxOctet || len(r.members) >= maxOctet {
		r.mu.Unlock()
		return nil, nil, ErrRoomFull
	}
	ip := fmt.Sprintf("10.0.0.%d", r.nextOctet)
	r.nextOctet++
	mem := &Member{Peer: p, UserID: userID, Username: peerName(p), VirtualIP: ip, JoinedAt: now}
	r.members[userID] = mem
	r.mu.Unlock()

	m.mu.Lock()
	if _, dup := m.byUser[userID]; dup {
		m.mu.Unlock()
		r.mu.Lock()
		delete(r.members, userID)
		r.nextOctet--
		r.mu.Unlock()
		return nil, nil, ErrAlreadyInRoom
	}
	if _, gone := m.rooms[code]; !gone {
		m.mu.Unlock()
		r.mu.Lock()
		delete(r.members, userID)
		r.nextOctet--
		r.mu.Unlock()
		return nil, nil, ErrNotFound
	}
	m.byUser[userID] = code
	m.mu.Unlock()

	var roomRowID int64
	err := m.d.QueryRowContext(ctx, `SELECT id FROM rooms WHERE code = ?`, code).Scan(&roomRowID)
	if err != nil {
		return nil, nil, err
	}
	if _, err := m.d.ExecContext(ctx,
		`INSERT INTO room_members (room_id, user_id, username, virtual_ip, is_admin, joined_at) VALUES (?, ?, ?, ?, 0, ?)`,
		roomRowID, userID, mem.Username, ip, now); err != nil {
		return nil, nil, err
	}
	return r, mem, nil
}

// Remove ejects a user from their room; when the last member leaves, the room
// row is deleted. Returns the room (may now be empty) and the ejected member.
func (m *Manager) Remove(ctx context.Context, userID int64) (*Room, *Member, error) {
	m.mu.Lock()
	code := m.byUser[userID]
	if code == "" {
		m.mu.Unlock()
		return nil, nil, ErrNotMember
	}
	r := m.rooms[code]
	delete(m.byUser, userID)
	var mem *Member
	var empty bool
	if r != nil {
		r.mu.Lock()
		mem = r.members[userID]
		delete(r.members, userID)
		empty = len(r.members) == 0
		r.mu.Unlock()
	}
	if empty {
		delete(m.rooms, code)
	}
	m.mu.Unlock()

	if mem == nil {
		return r, nil, ErrNotMember
	}

	var roomRowID int64
	err := m.d.QueryRowContext(ctx, `SELECT id FROM rooms WHERE code = ?`, code).Scan(&roomRowID)
	if err == nil {
		_, _ = m.d.ExecContext(ctx, `DELETE FROM room_members WHERE room_id = ? AND user_id = ?`, roomRowID, userID)
		if empty {
			_, _ = m.d.ExecContext(ctx, `DELETE FROM room_members WHERE room_id = ?`, roomRowID)
		}
	}
	if empty {
		_, _ = m.d.ExecContext(ctx, `DELETE FROM rooms WHERE code = ?`, code)
	}
	return r, mem, nil
}

// Drop force-closes a room (admin action); every member is disconnected.
func (m *Manager) Drop(code, msgType string, data any) error {
	m.mu.Lock()
	r := m.rooms[code]
	if r == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	delete(m.rooms, code)
	r.mu.Lock()
	members := make([]*Member, 0, len(r.members))
	for uid, mem := range r.members {
		delete(m.byUser, uid)
		members = append(members, mem)
	}
	r.members = map[int64]*Member{}
	r.mu.Unlock()
	m.mu.Unlock()

	ctx := context.Background()
	var roomRowID int64
	if err := m.d.QueryRowContext(ctx, `SELECT id FROM rooms WHERE code = ?`, code).Scan(&roomRowID); err == nil {
		_, _ = m.d.ExecContext(ctx, `DELETE FROM room_members WHERE room_id = ?`, roomRowID)
	}
	_, _ = m.d.ExecContext(ctx, `DELETE FROM rooms WHERE code = ?`, code)

	for _, mem := range members {
		mem.Peer.Disconnect(msgType, data)
	}
	return nil
}

func (m *Manager) Get(code string) *Room {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.rooms[code]
}

func (m *Manager) RoomOf(userID int64) *Room {
	m.mu.RLock()
	code := m.byUser[userID]
	m.mu.RUnlock()
	if code == "" {
		return nil
	}
	return m.Get(code)
}

func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.rooms)
}

func (m *Manager) List() []Info {
	m.mu.RLock()
	codes := make([]string, 0, len(m.rooms))
	for c := range m.rooms {
		codes = append(codes, c)
	}
	m.mu.RUnlock()
	sort.Strings(codes)
	out := make([]Info, 0, len(codes))
	for _, c := range codes {
		if r := m.Get(c); r != nil {
			out = append(out, r.Info())
		}
	}
	return out
}

// Broadcast relays a message to every member of r except fromUserID.
func (m *Manager) Broadcast(r *Room, fromUserID int64, msgType string, data any) {
	r.Each(func(mem *Member) {
		if mem.UserID != fromUserID {
			mem.Peer.Enqueue(msgType, data)
		}
	})
}

func (m *Manager) SetAdmin(ctx context.Context, r *Room, userID int64, admin bool) error {
	mem := r.Member(userID)
	if mem == nil {
		return ErrNotMember
	}
	r.mu.Lock()
	mem.IsAdmin = admin || r.OwnerID == userID // owner always admin
	r.mu.Unlock()

	var roomRowID int64
	if err := m.d.QueryRowContext(ctx, `SELECT id FROM rooms WHERE code = ?`, r.Code).Scan(&roomRowID); err == nil {
		b := 0
		if mem.IsAdmin {
			b = 1
		}
		_, _ = m.d.ExecContext(ctx, `UPDATE room_members SET is_admin = ? WHERE room_id = ? AND user_id = ?`, b, roomRowID, userID)
	}
	return nil
}

func (m *Manager) TransferOwner(ctx context.Context, r *Room, newOwnerID int64) error {
	r.mu.Lock()
	if r.members[newOwnerID] == nil {
		r.mu.Unlock()
		return ErrNotMember
	}
	r.OwnerID = newOwnerID
	r.members[newOwnerID].IsAdmin = true
	r.mu.Unlock()

	_, _ = m.d.ExecContext(ctx, `UPDATE rooms SET owner_id = ? WHERE code = ?`, newOwnerID, r.Code)
	return nil
}

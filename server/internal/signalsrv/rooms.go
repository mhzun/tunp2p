package signalsrv

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"tunp2p/server/internal/logging"
	"tunp2p/server/internal/signaling"
)

// inviteAlphabet is §4's no-ambiguity set: 0/O and 1/I are gone because these
// codes are read out loud over a voice channel.
const inviteAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

const (
	// defaultMaxMembers matches the client's own default in CreateRoom.
	defaultMaxMembers = 8
	// maxMembersLimit also bounds the address scan in allocateIP, which is a loop
	// over a room setting an untrusted client chose.
	maxMembersLimit = 256

	// seatRetention and ownerGrace are §4's two timers: a short blip keeps its
	// virtual IP, a vanished owner eventually takes the room down.
	seatRetention = 90 * time.Second
	ownerGrace    = 5 * time.Minute

	// sweepTick is how often the timers above are checked. It is deliberately
	// coarse: a retained seat is only ever observed by a client that has already
	// waited seconds for it.
	sweepTick = time.Second

	// maxAddrsPerPresence and the string caps below bound what one presence frame
	// can make the server keep per member: the roster is broadcast to everyone, so
	// an unbounded field here is an amplification primitive.
	maxAddrsPerPresence = 16
	maxAddrLen          = 64
	maxStringLenNAT     = 32
)

// occupant is one seat in one room.
//
// A seat outlives its socket: cn goes nil while the address and the role stay,
// which is the whole point of the retention window in §4 — SMB mappings and
// hosts records keyed on a virtual IP must not be invalidated by a Wi-Fi roam.
type occupant struct {
	cn        *session
	info      signaling.Member
	releaseAt time.Time
}

func (o *occupant) online() bool { return o.cn != nil }

// snapshot makes a copy that can cross a goroutine boundary. Every pushed member
// object goes through here, because the read goroutine that owns this seat keeps
// mutating o.info while another goroutine marshals the roster.
func (o *occupant) snapshot() signaling.Member {
	m := o.info
	m.LocalAddrs = append([]string(nil), o.info.LocalAddrs...)
	m.Online = o.online()
	return m
}

type room struct {
	id            string
	code          string
	name          string
	ownerID       string
	psk           string
	subnet        netip.Prefix
	maxMembers    int
	allowRelay    bool
	transport     string
	readonlyShare bool
	pskGeneration int
	createdAt     int64

	occupants map[string]*occupant

	// ownerGoneAt is when this room dissolves because the owner has not come
	// back. Zero while the owner holds a live seat.
	ownerGoneAt time.Time
}

// registry owns all room state. Nothing here is durable: §4 says a restart
// clears the rooms, and that is what makes reattaching a seat by member id safe —
// the token is the only thing a reconnecting client can prove.
type registry struct {
	mu sync.Mutex

	srv   *Server
	log   *logging.Logger
	rooms map[string]*room
	// byCode is the invite lookup; codes are unique by construction, so a
	// collision is resolved by regenerating rather than by a list.
	byCode map[string]string
	// memberRoom is the only answer to "is this member in a room", and it is
	// deliberately kept for an owner whose seat has been released: while the grace
	// timer runs the room still belongs to that member.
	memberRoom map[string]string

	stop chan struct{}
	done chan struct{}
}

func newRegistry(srv *Server) *registry {
	return &registry{
		srv:        srv,
		log:        logging.With("comp", "signalsrv", "sub", "rooms"),
		rooms:      map[string]*room{},
		byCode:     map[string]string{},
		memberRoom: map[string]string{},
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
	}
}

// start launches the janitor. Pushing under the registry lock is safe for the
// whole file because submit is a non-blocking channel send: a session that
// re-enters this registry after its socket dies only waits for the lock we hold,
// and no session code path takes a lock before calling here.
func (r *registry) start() {
	go r.sweepLoop()
}

func (r *registry) stopSweep() {
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	<-r.done
}

func (r *registry) sweepLoop() {
	defer close(r.done)
	ticker := time.NewTicker(sweepTick)
	defer ticker.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-ticker.C:
			r.sweep(time.Now())
		}
	}
}

// sweep releases expired seats and dissolves rooms whose owner never came back.
func (r *registry) sweep(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for id, rm := range r.rooms {
		if !rm.ownerGoneAt.IsZero() && !now.Before(rm.ownerGoneAt) {
			r.dissolveLocked(rm, "owner_lost", "")
			delete(r.rooms, id)
			delete(r.byCode, rm.code)
			continue
		}
		for memberID, o := range rm.occupants {
			if o.online() || o.releaseAt.IsZero() || now.Before(o.releaseAt) {
				continue
			}
			delete(rm.occupants, memberID)
			if memberID == rm.ownerID {
				// The seat is gone but the room is not: the owner may still
				// return inside the grace window and get .1 back.
				continue
			}
			delete(r.memberRoom, memberID)
			r.broadcastOthersLocked(rm, memberID, signaling.TypeMemberLeave, signaling.MemberChange{Member: o.snapshot()})
		}
	}
}

// inRoom reports the room a member occupies, if any.
func (r *registry) inRoom(memberID string) (*room, bool) {
	id, ok := r.memberRoom[memberID]
	if !ok {
		return nil, false
	}
	rm, ok := r.rooms[id]
	if !ok {
		// A room vanished without the index being cleaned (a restart cannot do
		// this, but a future eviction path could). Self-heal rather than strand
		// the member in "already in a room" forever.
		delete(r.memberRoom, memberID)
		return nil, false
	}
	return rm, true
}

// seat returns the occupant record for a member.
func (r *registry) seat(memberID string) (*room, *occupant, bool) {
	rm, ok := r.inRoom(memberID)
	if !ok {
		return nil, nil, false
	}
	o, ok := rm.occupants[memberID]
	if !ok {
		return rm, nil, false
	}
	return rm, o, true
}

// canManage reports whether memberID may administer the room it occupies.
func (r *registry) canManage(memberID string) (*room, *occupant, bool) {
	rm, o, ok := r.seat(memberID)
	if !ok || o == nil {
		return nil, nil, false
	}
	return rm, o, o.info.Role == signaling.RoleOwner || o.info.Role == signaling.RoleAdmin
}

// attach binds a live session to the seat it still holds, which is what lets a
// reconnecting client be told about its room in welcome instead of having to join
// again. Called on the authenticated-connect path.
func (r *registry) attach(memberID string, cn *session) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, ok := r.inRoom(memberID)
	if !ok {
		return
	}
	o, hasSeat := rm.occupants[memberID]
	if !hasSeat {
		if memberID != rm.ownerID {
			delete(r.memberRoom, memberID)
			return
		}
		// The owner returned inside the grace window after the seat itself had
		// timed out: rebuild it at the address §4 reserves.
		addr, err := r.allocateLocked(rm, rm.ownerID)
		if err != nil {
			r.dissolveLocked(rm, "owner_lost", "")
			delete(r.rooms, rm.id)
			delete(r.byCode, rm.code)
			return
		}
		o = &occupant{info: signaling.Member{
			MemberID: memberID,
			Role:     signaling.RoleOwner,
			TunIP:    addr.String(),
			Online:   true,
			LastSeen: time.Now().Unix(),
		}}
		rm.occupants[memberID] = o
	}
	o.cn = cn
	o.releaseAt = time.Time{}
	o.info.Online = true
	o.info.LastSeen = time.Now().Unix()
	if memberID == rm.ownerID {
		rm.ownerGoneAt = time.Time{}
	}
	r.broadcastOthersLocked(rm, memberID, signaling.TypeMemberUpdate, signaling.MemberChange{Member: o.snapshot()})
}

// leave marks the seat offline when a socket dies and starts both timers.
func (r *registry) leave(cn *session) {
	if !cn.authed {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, o, ok := r.seat(cn.memberID)
	if !ok || o == nil || o.cn != cn {
		// Either not in a room at all, or this session was already superseded by
		// a newer one for the same member: the new socket must not lose its seat
		// because the old one finally got closed.
		return
	}
	o.cn = nil
	o.info.Online = false
	o.info.LastSeen = time.Now().Unix()
	o.releaseAt = time.Now().Add(r.srv.cfg.SeatRetention)
	if cn.memberID == rm.ownerID {
		rm.ownerGoneAt = time.Now().Add(r.srv.cfg.OwnerGrace)
	}
	r.broadcastOthersLocked(rm, cn.memberID, signaling.TypeMemberUpdate, signaling.MemberChange{Member: o.snapshot()})
}

// create makes a room for an authenticated member that occupies no seat.
func (r *registry) create(cn *session, spec roomSpec) (*signaling.Room, string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, ok := r.inRoom(cn.memberID); ok {
		return nil, signaling.CodeAlreadyInRoom
	}
	id, err := randomID("R")
	if err != nil {
		return nil, signaling.CodeInternal
	}
	code, err := r.newCodeLocked()
	if err != nil {
		return nil, signaling.CodeInternal
	}
	rm := &room{
		id:            id,
		code:          code,
		name:          spec.Name,
		ownerID:       cn.memberID,
		psk:           spec.PSK,
		subnet:        spec.Subnet,
		maxMembers:    spec.MaxMembers,
		allowRelay:    spec.AllowRelay,
		transport:     spec.Transport,
		readonlyShare: spec.ReadonlyShare,
		pskGeneration: 1,
		createdAt:     time.Now().Unix(),
		occupants:     map[string]*occupant{},
	}
	addr, err := r.allocateLocked(rm, cn.memberID)
	if err != nil {
		return nil, signaling.CodeInternal
	}
	rm.occupants[cn.memberID] = &occupant{
		cn: cn,
		info: signaling.Member{
			MemberID: cn.memberID,
			Nickname: cn.nickname,
			Role:     signaling.RoleOwner,
			TunIP:    addr.String(),
			Online:   true,
			LastSeen: time.Now().Unix(),
		},
	}
	r.rooms[id] = rm
	r.byCode[code] = id
	r.memberRoom[cn.memberID] = id
	doc := r.documentLocked(rm)
	return doc, ""
}

// join adds a member to an existing room. Every refusal here is one of §4's four
// codes, and the order matters: a banned member must not learn whether the PSK
// they just guessed was right.
func (r *registry) join(cn *session, code, psk, nickname string) (*signaling.Room, string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	id, ok := r.byCode[code]
	if !ok {
		return nil, signaling.CodeRoomNotFound
	}
	rm := r.rooms[id]
	if rm == nil {
		delete(r.byCode, code)
		return nil, signaling.CodeRoomNotFound
	}
	if _, held := r.inRoom(cn.memberID); held {
		return nil, signaling.CodeAlreadyInRoom
	}
	if r.srv.accounts.IsBanned(rm.ownerID, cn.memberID) {
		return nil, signaling.CodeBanned
	}
	if !pskEqual(rm.psk, psk) {
		return nil, signaling.CodePSKMismatch
	}
	if len(rm.occupants) >= rm.maxMembers {
		return nil, signaling.CodeRoomFull
	}
	addr, err := r.allocateLocked(rm, cn.memberID)
	if err != nil {
		return nil, signaling.CodeRoomFull
	}
	show := nickname
	if show == "" {
		show = cn.nickname
	}
	o := &occupant{
		cn: cn,
		info: signaling.Member{
			MemberID: cn.memberID,
			Nickname: show,
			Role:     signaling.RoleMember,
			TunIP:    addr.String(),
			Online:   true,
			LastSeen: time.Now().Unix(),
		},
	}
	rm.occupants[cn.memberID] = o
	r.memberRoom[cn.memberID] = rm.id

	doc := r.documentLocked(rm)
	// §5: the joiner gets the authoritative full roster, the others get the
	// single-member event. The joiner must not see its own arrival.
	cn.push(signaling.TypeRoster, signaling.Roster{Members: r.membersLocked(rm)})
	r.broadcastOthersLocked(rm, cn.memberID, signaling.TypeMemberJoin, signaling.MemberChange{Member: o.snapshot()})
	return doc, ""
}

// leaveRoom is room_leave: the owner leaving dissolves the room for everyone,
// because nobody else can kick anyone or rotate the password any more (§4).
func (r *registry) leaveRoom(memberID string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, o, ok := r.seat(memberID)
	if !ok || o == nil {
		return "", false
	}
	if memberID == rm.ownerID {
		code := rm.code
		// The owner asked to leave, so they are the one member who must keep their
		// socket and receive an ack rather than a room_closed.
		r.dissolveLocked(rm, "owner_left", memberID)
		delete(r.rooms, rm.id)
		delete(r.byCode, code)
		return rm.id, true
	}
	delete(rm.occupants, memberID)
	delete(r.memberRoom, memberID)
	// Cleared before the snapshot so the departure the others see is an offline
	// member: an event that still said online=true would leave a client that
	// ignores the type name with a live-looking peer.
	o.cn = nil
	o.info.Online = false
	o.info.LastSeen = time.Now().Unix()
	r.broadcastOthersLocked(rm, memberID, signaling.TypeMemberLeave, signaling.MemberChange{Member: o.snapshot()})
	return rm.id, true
}

// rename changes the display name.
func (r *registry) rename(memberID, name string) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, _, ok := r.canManage(memberID)
	if !ok {
		return signaling.CodePermissionDenied
	}
	rm.name = name
	return ""
}

// rotatePSK installs a new room password and returns what the owner should hand
// out. The empty request field means "generate one".
func (r *registry) rotatePSK(memberID, psk string) (signaling.PSKRotateAck, string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, _, ok := r.canManage(memberID)
	if !ok {
		return signaling.PSKRotateAck{}, signaling.CodePermissionDenied
	}
	if psk == "" {
		generated, err := randomString(12)
		if err != nil {
			return signaling.PSKRotateAck{}, signaling.CodeInternal
		}
		psk = generated
	}
	rm.psk = psk
	rm.pskGeneration++
	ack := signaling.PSKRotateAck{PSK: psk, PSKGeneration: rm.pskGeneration}
	update := signaling.PSKUpdated{PSK: psk, PSKGeneration: rm.pskGeneration}
	r.broadcastOthersLocked(rm, memberID, signaling.TypePSKUpdated, update)
	return ack, ""
}

// presence stores what a member reported about its own network and rebroadcasts
// it. The socket's source address is added here rather than at connect time: an
// address is only a candidate once the member has said it is talking about itself.
func (r *registry) presence(memberID string, remote string, req signaling.PresenceReq) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, o, ok := r.seat(memberID)
	if !ok || o == nil {
		return signaling.CodeNotInRoom
	}
	if req.Nickname != "" {
		o.info.Nickname = req.Nickname
	}
	if req.DeviceName != "" {
		o.info.DeviceName = req.DeviceName
	}
	if req.Hostname != "" {
		o.info.Hostname = req.Hostname
	}
	if req.StaticPub != "" {
		o.info.StaticPub = req.StaticPub
	}
	if req.LocalAddrs != nil {
		o.info.LocalAddrs = append([]string(nil), req.LocalAddrs...)
	}
	if req.PublicV4 != "" {
		o.info.PublicV4 = req.PublicV4
	}
	if req.PublicV6 != "" {
		o.info.PublicV6 = req.PublicV6
	}
	if req.NATType != "" {
		o.info.NATType = req.NATType
	}
	o.info.Observed = remote
	o.info.LastSeen = time.Now().Unix()
	o.info.Online = o.online()
	r.broadcastOthersLocked(rm, memberID, signaling.TypeMemberUpdate, signaling.MemberChange{Member: o.snapshot()})
	return ""
}

// setRole promotes or demotes. Ownership never moves (§5's frame comment), so the
// owner is refused.
func (r *registry) setRole(memberID, targetID, role string) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, _, ok := r.canManage(memberID)
	if !ok {
		return signaling.CodePermissionDenied
	}
	target, exists := rm.occupants[targetID]
	if !exists || targetID == rm.ownerID {
		return signaling.CodeInvalidArgument
	}
	if role != signaling.RoleAdmin && role != signaling.RoleMember {
		return signaling.CodeInvalidArgument
	}
	target.info.Role = role
	// Everyone in the room is told, the promoted member included: their own role
	// decides which buttons the shell shows, so leaving them to guess is how a
	// demoted admin keeps issuing owner frames.
	r.broadcastLocked(rm, signaling.TypeMemberUpdate, signaling.MemberChange{Member: target.snapshot()})
	return ""
}

// evict removes a member now, optionally recording a permanent ban.
func (r *registry) evict(memberID, targetID, reason string, ban, permanent bool) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, _, ok := r.canManage(memberID)
	if !ok {
		return signaling.CodePermissionDenied
	}
	if targetID == memberID {
		return signaling.CodeInvalidArgument
	}
	target, exists := rm.occupants[targetID]
	if !exists {
		return signaling.CodeInvalidArgument
	}
	if ban && permanent {
		// Written before the eviction on purpose: a ban that failed to persist
		// must not silently become a kick, because the operator would then believe
		// the member is locked out when a reconnect would put them straight back in.
		if err := r.srv.accounts.Ban(rm.ownerID, targetID, reason); err != nil {
			r.log.Error("ban persist failed", "err", err, "room", rm.id)
			return signaling.CodeInternal
		}
	}
	delete(rm.occupants, targetID)
	delete(r.memberRoom, targetID)

	// The seat is emptied before the copy goes out: everyone else must be told
	// about a departed member, not about one that still looks connected.
	victim := target.cn
	target.cn = nil
	target.info.Online = false
	target.info.LastSeen = time.Now().Unix()

	kicked := signaling.Kicked{Reason: reason, Banned: ban, RoomID: rm.id, Operator: memberID}
	if victim != nil {
		victim.push(signaling.TypeKicked, kicked)
		// 1000 rather than a policy code: the client reads `kicked` as the reason
		// and must not classify the socket as a transport failure.
		victim.closeLater(websocketCloseNormal, "kicked")
	}
	r.broadcastOthersLocked(rm, targetID, signaling.TypeMemberLeave, signaling.MemberChange{Member: target.snapshot()})
	return ""
}

// unban lifts a stored permanent ban for this room's owner namespace.
func (r *registry) unban(memberID, targetID string) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, _, ok := r.canManage(memberID)
	if !ok {
		return signaling.CodePermissionDenied
	}
	if err := r.srv.accounts.Unban(rm.ownerID, targetID); err != nil {
		r.log.Error("unban persist failed", "err", err, "room", rm.id)
		return signaling.CodeInternal
	}
	return ""
}

// route finds the live session a relay frame is addressed to, refusing on the
// room-level settings before it says anything about the target.
//
// Only the session pointer leaves the lock: the room must not, because a caller
// that read allowRelay after unlocking would be racing the writers of room_create
// and member_role. A *session is safe to use unlocked because its only reachable
// state here is the send channel.
func (r *registry) route(fromID, toID string) (*session, string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	rm, o, ok := r.seat(fromID)
	if !ok || o == nil {
		return nil, signaling.CodeNotInRoom
	}
	if !rm.allowRelay {
		return nil, signaling.CodeRelayDisabled
	}
	target, exists := rm.occupants[toID]
	if !exists || !target.online() {
		// An offline seat is still a member, so telling "member_offline" from
		// "not in this room" would leak who is in the room to anyone relaying at
		// random ids; the protocol's §8 wording is the friendlier half of that
		// ambiguity, so both answers use it.
		return nil, signaling.CodeMemberOffline
	}
	return target.cn, ""
}

// documentOf is the room snapshot welcome carries.
func (r *registry) documentOf(memberID string) *signaling.Room {
	r.mu.Lock()
	defer r.mu.Unlock()
	rm, ok := r.inRoom(memberID)
	if !ok {
		return nil
	}
	return r.documentLocked(rm)
}

// rosterOf is the full member list for a member that occupies a seat.
func (r *registry) rosterOf(memberID string) ([]signaling.Member, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rm, _, ok := r.seat(memberID)
	if !ok {
		return nil, signaling.CodeNotInRoom
	}
	return r.membersLocked(rm), ""
}

func (r *registry) roomCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.rooms)
}

// shutdown closes every room with the reason the operator will read in the log.
func (r *registry) shutdown(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rm := range r.rooms {
		r.dissolveLocked(rm, reason, "")
	}
	for key := range r.rooms {
		delete(r.rooms, key)
	}
	for key := range r.byCode {
		delete(r.byCode, key)
	}
}

// membersLocked returns the roster ordered by virtual address, so two clients
// reading at the same instant get byte-identical lists.
func (r *registry) membersLocked(rm *room) []signaling.Member {
	out := make([]signaling.Member, 0, len(rm.occupants))
	for _, o := range rm.occupants {
		out = append(out, o.snapshot())
	}
	sort.Slice(out, func(i, j int) bool {
		a, aerr := netip.ParseAddr(out[i].TunIP)
		b, berr := netip.ParseAddr(out[j].TunIP)
		if aerr != nil || berr != nil {
			return out[i].MemberID < out[j].MemberID
		}
		if c := a.Compare(b); c != 0 {
			return c < 0
		}
		return out[i].MemberID < out[j].MemberID
	})
	return out
}

func (r *registry) documentLocked(rm *room) *signaling.Room {
	return &signaling.Room{
		ID:            rm.id,
		Code:          rm.code,
		Name:          rm.name,
		OwnerID:       rm.ownerID,
		Subnet:        rm.subnet.String(),
		MaxMembers:    rm.maxMembers,
		AllowRelay:    rm.allowRelay,
		Transport:     rm.transport,
		ReadonlyAddr:  rm.readonlyShare,
		PSKGeneration: rm.pskGeneration,
		Members:       r.membersLocked(rm),
	}
}

// broadcastLocked pushes to every live seat in the room, including memberID.
func (r *registry) broadcastLocked(rm *room, typ string, data any) {
	for _, o := range rm.occupants {
		if o.cn != nil {
			o.cn.push(typ, data)
		}
	}
}

func (r *registry) broadcastOthersLocked(rm *room, memberID, typ string, data any) {
	for id, o := range rm.occupants {
		if id == memberID || o.cn == nil {
			continue
		}
		o.cn.push(typ, data)
	}
}

// dissolveLocked tells every live member the room is gone and clears the index.
//
// except names the member whose own request caused the dissolution — for
// room_leave that member is still authenticated and is waiting on an ack, so
// pushing room_closed and a close frame onto their queue would swallow the
// response behind the socket teardown.
func (r *registry) dissolveLocked(rm *room, reason, except string) {
	payload := signaling.RoomClosed{Reason: reason, RoomID: rm.id}
	for memberID, o := range rm.occupants {
		if memberID != except && o.cn != nil {
			o.cn.push(signaling.TypeRoomClosed, payload)
			o.cn.closeLater(websocketCloseGoingAway, "room closed")
		}
		delete(r.memberRoom, memberID)
	}
	rm.occupants = map[string]*occupant{}
}

// newCodeLocked returns an unused invite code. The retry bound is not about
// entropy: 32 characters of alphabet gives 30^8 codes, so hitting the cap means
// the table is full of rooms a client is creating in a loop.
func (r *registry) newCodeLocked() (string, error) {
	for attempt := 0; attempt < 64; attempt++ {
		code, err := randomInviteCode()
		if err != nil {
			return "", err
		}
		if _, taken := r.byCode[code]; !taken {
			return code, nil
		}
	}
	return "", errors.New("signalsrv: no free invite code")
}

// allocateLocked picks the seat address: .1 always belongs to the owner and every
// other member gets the lowest free address (§4).
//
// The scan length is the proof that it terminates on a hostile subnet: at most
// maxMembers seats can be occupied, so among the first maxMembers+2 host
// addresses one is always free, and the loop never walks a /8.
func (r *registry) allocateLocked(rm *room, memberID string) (netip.Addr, error) {
	if !rm.subnet.Addr().Is4() {
		return netip.Addr{}, errors.New("signalsrv: only IPv4 subnets allocate addresses")
	}
	limit := rm.maxMembers + 2
	if free := hostCount(rm.subnet); int64(limit) > free {
		limit = int(free)
	}

	used := make(map[netip.Addr]bool, len(rm.occupants)+2)
	for _, o := range rm.occupants {
		if addr, err := netip.ParseAddr(o.info.TunIP); err == nil {
			used[addr] = true
		}
	}

	isOwner := memberID == rm.ownerID
	addr := rm.subnet.Addr()
	for offset := 1; offset <= limit; offset++ {
		addr = addr.Next()
		if !rm.subnet.Contains(addr) {
			break
		}
		// offset 1 is the first host address, reserved for whoever owns the room
		// even while their seat is temporarily released.
		if offset == 1 && !isOwner {
			continue
		}
		if used[addr] {
			continue
		}
		return addr, nil
	}
	return netip.Addr{}, fmt.Errorf("signalsrv: subnet %s has no free seat", rm.subnet.String())
}

// hostCount is the number of assignable host addresses in a prefix. /31 and /32
// have none, and the shift is clamped so a /0 in a hostile subnet cannot overflow.
func hostCount(p netip.Prefix) int64 {
	if p.Bits() >= 31 {
		return 0
	}
	bits := uint(32 - p.Bits())
	if bits > 30 {
		bits = 30
	}
	return int64(1)<<bits - 2
}

// randomInviteCode is the XXXX-XXXX shape §4 defines.
func randomInviteCode() (string, error) {
	left, err := randomString(4)
	if err != nil {
		return "", err
	}
	right, err := randomString(4)
	if err != nil {
		return "", err
	}
	return left + "-" + right, nil
}

func randomString(n int) (string, error) {
	out := make([]byte, n)
	max := big.NewInt(int64(len(inviteAlphabet)))
	for i := range out {
		// Uniform by construction: masking a random byte would drop the letters
		// past the end of the alphabet, and a biased invite code is a guessable one.
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("signalsrv: random string: %w", err)
		}
		out[i] = inviteAlphabet[v.Int64()]
	}
	return string(out), nil
}

func randomID(prefix string) (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("signalsrv: random id: %w", err)
	}
	return prefix + "-" + strings.ToUpper(hex.EncodeToString(b)), nil
}

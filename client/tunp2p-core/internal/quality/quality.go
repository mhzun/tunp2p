// Package quality turns netcore's per-tick peer snapshots into the numbers the
// interface shows over time: smoothed RTT, its spread, path changes and a
// room-wide summary.
//
// The data plane already measures a peer's round trip and loss, but only for
// right now. Whether a link is good is a question about a window, and a
// "connection keeps switching path" complaint is only visible if somebody keeps
// the history. That somebody is this package, and it is deliberately the only
// place the history lives.
package quality

import (
	"sort"
	"sync"
	"time"

	"tunp2p/core/internal/logging"
	"tunp2p/core/internal/netcore"
)

const (
	// DefaultHistory is how many samples one peer keeps. At one sample per
	// second that is two minutes, which is long enough to answer "was it
	// always bad or did it just go bad".
	DefaultHistory = 120
	// DefaultForget is how long a peer that stopped appearing keeps its
	// history. A member who reconnects within that window gets the same chart
	// back rather than a suspiciously clean slate.
	DefaultForget = 10 * time.Minute
)

// Point is one sample of a peer's link.
type Point struct {
	At       time.Time `json:"at"`
	RTTMS    int64     `json:"rtt_ms"`
	RTTUS    int64     `json:"rtt_us"`
	JitterMS int64     `json:"jitter_ms"`
	LossPct  float64   `json:"loss_pct"`
	Path     string    `json:"path"`
}

// Peer is what a window of samples says about one member.
type Peer struct {
	ID       string `json:"id"`
	Nickname string `json:"nickname"`
	Online   bool   `json:"online"`
	Path     string `json:"path"`
	Link     string `json:"link"`

	// Samples is how many readings the window actually holds, so the interface
	// can say "近 3 秒" instead of implying a full history.
	Samples int `json:"samples"`

	// RTTMS is the smoothed round trip, RTTMinMS/RTTMaxMS the spread inside the
	// window. A peer whose average hides a two second spike is exactly the
	// complaint the panel exists to answer.
	RTTMS    int64   `json:"rtt_ms"`
	RTTUS    int64   `json:"rtt_us"`
	RTTMinMS int64   `json:"rtt_min_ms"`
	RTTMaxMS int64   `json:"rtt_max_ms"`
	JitterMS int64   `json:"jitter_ms"`
	LossPct  float64 `json:"loss_pct"`

	// PathChanges counts switches inside the window. More than a couple means
	// the address the hole punch found is not stable.
	PathChanges int `json:"path_changes"`
	// Flapping marks that instability so the diagnostics page can name it.
	Flapping bool `json:"flapping"`

	LastChange time.Time `json:"last_change,omitempty"`
}

// Summary is the room-wide view the connection page and diagnostics share.
type Summary struct {
	Peers   int `json:"peers"`
	Online  int `json:"online"`
	Direct  int `json:"direct"`
	Relayed int `json:"relayed"`

	// RTTMS is the best round trip the room can offer and WorstRTTMS the
	// slowest live one; the labels are deliberately not "average", because an
	// average over an idle member is meaningless.
	AvgRTTMS   int64  `json:"avg_rtt_ms"`
	WorstRTTMS int64  `json:"worst_rtt_ms"`
	WorstID    string `json:"worst_id,omitempty"`

	PathChanges int `json:"path_changes"`
	LossyPeers  int `json:"lossy_peers"`
}

// Tracker holds the windows.
type Tracker struct {
	cfg     Config
	log     *logging.Logger
	now     func() time.Time
	maxLost time.Duration

	mu      sync.Mutex
	history map[string]*window
}

// Config tunes the tracker; a zero value is the shape the interface expects.
type Config struct {
	History int
	Forget  time.Duration
}

// New returns a tracker with the given window sizes.
func New(cfg Config) *Tracker {
	h := cfg.History
	if h <= 0 {
		h = DefaultHistory
	}
	forget := cfg.Forget
	if forget <= 0 {
		forget = DefaultForget
	}
	return &Tracker{
		cfg:     cfg,
		log:     logging.With("comp", "quality"),
		now:     time.Now,
		maxLost: forget,
		history: map[string]*window{},
	}
}

// window is one peer's ring of samples plus what happened to it.
type window struct {
	nickname string
	points   []Point
	path     string
	changes  int
	lastSeen time.Time
	lastAt   time.Time // last time a change was recorded
	online   bool
	link     string
}

// Observe records one status tick. It takes the same snapshots the members
// endpoint returns, so the two can never disagree about what a peer's RTT was.
func (t *Tracker) Observe(peers []netcore.Snapshot) {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()

	for _, snapshot := range peers {
		if snapshot.ID == "" {
			continue
		}
		w := t.history[snapshot.ID]
		if w == nil {
			w = &window{path: string(snapshot.Path)}
			t.history[snapshot.ID] = w
		}
		w.nickname = snapshot.Nickname
		w.online = snapshot.Online
		w.link = string(snapshot.Link)
		w.lastSeen = now

		// A peer that has no session yet reports a zero round trip. Recording
		// it would drag the smoothed value toward zero during punching, which
		// is the opposite of what the panel is for.
		if snapshot.Online && snapshot.RTTUS > 0 {
			w.points = append(w.points, Point{
				At:       now,
				RTTMS:    snapshot.RTTMS,
				RTTUS:    snapshot.RTTUS,
				JitterMS: snapshot.JitterMS,
				LossPct:  snapshot.LossPct,
				Path:     string(snapshot.Path),
			})
			if over := len(w.points) - t.capacity(); over > 0 {
				w.points = append([]Point(nil), w.points[over:]...)
			}
			w.lastAt = now
		}

		if path := string(snapshot.Path); path != "" && path != w.path {
			// Counting the switch itself, not the samples around it, is what
			// makes "打洞路径反复切换" a fact rather than a guess.
			w.changes++
			w.path = path
			t.log.Info("peer path changed", "peer", snapshot.ID, "to", path)
		}
	}

	t.forget(now)
}

// capacity is the sample count one peer keeps.
func (t *Tracker) capacity() int {
	if t.cfg.History > 0 {
		return t.cfg.History
	}
	return DefaultHistory
}

// forget drops a peer that has stopped appearing. A member who leaves the room
// is the ordinary reason, and a stale window would otherwise outlive the roster.
func (t *Tracker) forget(now time.Time) {
	for id, w := range t.history {
		if now.Sub(w.lastSeen) > t.maxLost {
			delete(t.history, id)
		}
	}
}

// Peer returns the window for one member. The second result is false when the
// peer has never been observed, which the callers show as "尚无数据".
func (t *Tracker) Peer(id string) (Peer, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.history[id]
	if w == nil {
		return Peer{}, false
	}
	return w.view(id), true
}

func (w *window) view(id string) Peer {
	out := Peer{
		ID:          id,
		Nickname:    w.nickname,
		Online:      w.online,
		Path:        w.path,
		Link:        w.link,
		Samples:     len(w.points),
		PathChanges: w.changes,
		LastChange:  w.lastAt,
	}
	if len(w.points) == 0 {
		return out
	}

	var total, totalUS, totalJitter, totalLoss float64
	minRTT := int64(0)
	maxRTT := int64(0)
	for i, p := range w.points {
		total += float64(p.RTTMS)
		totalUS += float64(p.RTTUS)
		totalJitter += float64(p.JitterMS)
		totalLoss += p.LossPct
		if i == 0 || p.RTTMS < minRTT {
			minRTT = p.RTTMS
		}
		if p.RTTMS > maxRTT {
			maxRTT = p.RTTMS
		}
	}
	out.RTTMinMS = minRTT
	out.RTTMaxMS = maxRTT
	out.JitterMS = int64(totalJitter / float64(len(w.points)))
	out.LossPct = round2(totalLoss / float64(len(w.points)))

	// The reported round trip keeps sub-millisecond resolution: a LAN peer
	// whose samples are all 400 µs must not read as 0 ms, so the average is
	// taken over the microsecond samples and only then rounded to a
	// millisecond for the label.
	averageUS := totalUS / float64(len(w.points))
	out.RTTUS = int64(averageUS)
	out.RTTMS = int64(averageUS/1000 + 0.5)
	if averageUS < 1000 {
		out.RTTMS = 1 // rounding a live sub-millisecond peer down to zero looks broken
	}
	out.Flapping = w.changes >= flappingChanges
	return out
}

// flappingChanges is how many switches inside one window make a link worth
// calling unstable.
const flappingChanges = 3

// Points returns a peer's samples, oldest first, for the chart.
func (t *Tracker) Points(id string) []Point {
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.history[id]
	if w == nil {
		return []Point{}
	}
	return append([]Point(nil), w.points...)
}

// Summary rolls the windows up for the connection page.
func (t *Tracker) Summary() Summary {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out Summary
	var rttSum, rttCount int64
	for id, w := range t.history {
		if !w.online {
			continue
		}
		out.Online++
		switch w.link {
		case string(netcore.LinkRelay):
			out.Relayed++
		case string(netcore.LinkDirect):
			out.Direct++
		}
		view := w.view(id)
		if view.RTTMS > out.WorstRTTMS {
			out.WorstRTTMS = view.RTTMS
			out.WorstID = id
		}
		if view.RTTUS > 0 {
			rttSum += view.RTTMS
			rttCount++
		}
		if view.LossPct >= lossyPeerPct {
			out.LossyPeers++
		}
		out.PathChanges += view.PathChanges
	}
	out.Peers = len(t.history)
	if rttCount > 0 {
		out.AvgRTTMS = rttSum / rttCount
	}
	return out
}

// lossyPeerPct is the point at which a member's packet loss is worth calling
// out on the diagnostics page.
const lossyPeerPct = 2

// Grade labels the room's link quality in the words the interface uses.
func (s Summary) Grade() string {
	switch {
	case s.Online == 0:
		return "无"
	case s.Relayed == s.Online:
		return "中继"
	case s.LossyPeers > 0 || s.PathChanges > 4:
		return "波动"
	case s.WorstRTTMS > 200:
		return "一般"
	case s.AvgRTTMS > 80:
		return "良好"
	default:
		return "优秀"
	}
}

// IDs lists the tracked peers, sorted, so a test or a log line is stable.
func (t *Tracker) IDs() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	ids := make([]string, 0, len(t.history))
	for id := range t.history {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Forget drops one peer's history immediately, which is what a kick or a leave
// calls so a rejoining member does not inherit an old chart.
func (t *Tracker) Forget(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.history, id)
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

// Package traffic turns the data plane's byte counters into the rates and the
// chart the interface shows.
//
// netcore counts cumulative bytes since the socket was bound, which is the only
// honest way to measure a link; every number a user sees here is a difference
// between two readings. Keeping that subtraction in one place is also what makes
// a counter reset — a core restart, or a fresh room — show up as a new baseline
// instead of a negative spike.
package traffic

import (
	"context"
	"sync"
	"time"

	"tunp2p/core/internal/logging"
)

// Defaults are what /api/traffic draws: thirty points across the last five
// minutes, sampled once a second.
const (
	DefaultInterval = time.Second
	DefaultWindow   = 5 * time.Minute
	DefaultPoints   = 30

	// maxReads bounds memory: a five minute window at one second per sample is
	// three hundred readings, and a caller who asks for a day at one hertz is
	// not going to look at eighty thousand of them.
	maxReads = 3600
)

// Counters is one reading of the data plane.
type Counters struct {
	At time.Time

	// BytesIn and BytesOut are the room's totals, including anything that came
	// through the relay.
	BytesIn  uint64
	BytesOut uint64

	// RelayIn and RelayOut are the part of those totals that cost a hop. The
	// ratio is what the traffic page uses to say "打洞成功率低".
	RelayIn  uint64
	RelayOut uint64

	// Sessions is how many peers currently hold a session, and DirectPeers how
	// many of them are not relayed.
	Sessions    int
	DirectPeers int
}

// Config tunes the sampler. A zero value is the shape the interface expects.
type Config struct {
	Interval time.Duration
	Window   time.Duration
	Points   int
}

func (c Config) normalize() Config {
	out := c
	if out.Interval <= 0 {
		out.Interval = DefaultInterval
	}
	if out.Window < out.Interval {
		out.Window = DefaultWindow
	}
	if out.Points <= 0 {
		out.Points = DefaultPoints
	}
	return out
}

// sample is one difference between two readings, plus the peer counts that were
// true when it was taken.
type sample struct {
	at time.Time
	// elapsed is the span this difference covers. Readings can arrive late or
	// irregularly, and a rate divided by the wrong span is worse than a rate
	// that is missing.
	elapsed  time.Duration
	down     uint64
	up       uint64
	relayIn  uint64
	relayOut uint64
	sessions int
	direct   int
}

// Sampler keeps the recent history and answers the traffic page.
type Sampler struct {
	cfg      Config
	log      *logging.Logger
	maxReads int

	mu        sync.Mutex
	reads     []sample
	last      Counters
	baselined bool
	started   time.Time
}

// New returns a sampler that holds Window of history sampled at Interval.
func New(cfg Config) *Sampler {
	c := cfg.normalize()
	steps := int(c.Window / c.Interval)
	if steps < 2*c.Points {
		steps = 2 * c.Points
	}
	if steps > maxReads {
		steps = maxReads
	}
	return &Sampler{cfg: c, log: logging.With("comp", "traffic"), maxReads: steps}
}

// Observe records one reading. The counters are cumulative, so only the
// difference from the previous reading is kept and a caller may pass readings
// that are seconds apart without changing what the chart means.
//
// A reading smaller than the previous one is a reset rather than a negative
// transfer: the baseline moves and the window starts over.
func (s *Sampler) Observe(c Counters) {
	if c.At.IsZero() {
		c.At = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started.IsZero() {
		s.started = c.At
	}

	if !s.baselined || c.BytesIn < s.last.BytesIn || c.BytesOut < s.last.BytesOut {
		s.last = c
		s.baselined = true
		s.reads = s.reads[:0]
		return
	}

	s.reads = append(s.reads, sample{
		at:       c.At,
		elapsed:  c.At.Sub(s.last.At),
		down:     c.BytesIn - s.last.BytesIn,
		up:       c.BytesOut - s.last.BytesOut,
		relayIn:  diff(c.RelayIn, s.last.RelayIn),
		relayOut: diff(c.RelayOut, s.last.RelayOut),
		sessions: c.Sessions,
		direct:   c.DirectPeers,
	})
	s.last = c

	// History is bounded by count, not by age: Window already says how far back
	// anything is kept, and compacting once per maxReads samples beats copying
	// the whole slice every second.
	if len(s.reads) >= 2*s.maxReads {
		s.reads = append([]sample(nil), s.reads[len(s.reads)-s.maxReads:]...)
	}
}

// Rates reports the current down and up rate, which is what /api/status and the
// traffic event carry. The newest interval is the only honest answer: an idle
// link reads zero rather than a stale average.
func (s *Sampler) Rates() (down, up int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reads) == 0 {
		return 0, 0
	}
	last := s.reads[len(s.reads)-1]
	return perSecond(last.down, last.elapsed), perSecond(last.up, last.elapsed)
}

// View is the traffic page's payload, exactly the keys docs/core-api.md lists.
type View struct {
	PeriodUp   int64   `json:"period_up"`
	PeriodDown int64   `json:"period_down"`
	PeakUp     int64   `json:"peak_up"`
	PeakDown   int64   `json:"peak_down"`
	TotalUp    int64   `json:"total_up"`
	TotalDown  int64   `json:"total_down"`
	Sessions   int     `json:"sessions"`
	RelayRatio float64 `json:"relay_ratio"`
	Up         []int64 `json:"up"`
	Down       []int64 `json:"down"`
}

// Window answers the traffic page for the requested period. Anything older than
// the retained history is simply the whole history; the page never notices, and
// a core that has only been up for a minute says so with a short chart.
func (s *Sampler) Window(window time.Duration) View {
	if window <= 0 {
		window = s.cfg.Window
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	view := View{
		// Totals are the counters themselves: the page's "累计" numbers cover
		// everything since the core started, not just the retained window.
		TotalDown: int64(s.last.BytesIn),
		TotalUp:   int64(s.last.BytesOut),
		Up:        []int64{},
		Down:      []int64{},
	}

	from := time.Now().Add(-window)
	var periodDown, periodUp, relay, all uint64
	inPeriod := make([]sample, 0, len(s.reads))
	for _, r := range s.reads {
		if r.at.Before(from) {
			continue
		}
		inPeriod = append(inPeriod, r)
		periodDown += r.down
		periodUp += r.up
		relay += r.relayIn + r.relayOut
		all += r.down + r.up
		if r.sessions > view.Sessions {
			view.Sessions = r.sessions
		}
	}
	view.PeriodDown = int64(periodDown)
	view.PeriodUp = int64(periodUp)
	if all > 0 {
		view.RelayRatio = float64(relay) / float64(all)
	}

	// Peaks are rates, not byte counts: a burst over one short interval is what
	// the page is asking about.
	for _, r := range inPeriod {
		if down := perSecond(r.down, r.elapsed); down > view.PeakDown {
			view.PeakDown = down
		}
		if up := perSecond(r.up, r.elapsed); up > view.PeakUp {
			view.PeakUp = up
		}
	}

	view.Down, view.Up = bucket(inPeriod, s.cfg.Points, from, time.Now())
	return view
}

// bucket collapses readings into at most Points values so the chart keeps its
// resolution whatever the sampling interval is.
func bucket(inPeriod []sample, points int, from, to time.Time) (down, up []int64) {
	down = make([]int64, points)
	up = make([]int64, points)
	if len(inPeriod) == 0 || !to.After(from) {
		return down, up
	}
	span := to.Sub(from)
	for _, r := range inPeriod {
		index := int(time.Duration(points) * r.at.Sub(from) / span)
		if index < 0 {
			index = 0
		}
		if index >= points {
			index = points - 1
		}
		// A bucket holds its peak, not its sum: summing makes a one second
		// burst look like a sustained transfer.
		if peak := perSecond(r.down, r.elapsed); peak > down[index] {
			down[index] = peak
		}
		if peak := perSecond(r.up, r.elapsed); peak > up[index] {
			up[index] = peak
		}
	}
	return down, up
}

// perSecond converts a byte count over an interval to bits per second, which is
// what the interface labels as a rate.
func perSecond(bytes uint64, elapsed time.Duration) int64 {
	if elapsed <= 0 {
		return 0
	}
	return int64(float64(bytes) * 8 / (float64(elapsed) / float64(time.Second)))
}

// diff subtracts without underflowing, which a relay counter that was reset
// while the total was not would otherwise cause.
func diff(now, then uint64) uint64 {
	if now < then {
		return 0
	}
	return now - then
}

// Watch samples counters from poll until ctx ends. It is the loop the engine
// runs; a test can call Observe directly instead of waiting on a ticker.
func (s *Sampler) Watch(ctx context.Context, poll func() Counters) {
	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()
	s.observe(poll)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.observe(poll)
		}
	}
}

func (s *Sampler) observe(poll func() Counters) {
	c := poll()
	if c.At.IsZero() {
		c.At = time.Now()
	}
	s.Observe(c)
}

// ParseWindow accepts the spellings the frontend sends (1h, 15m) and falls back
// to the configured window rather than failing the request.
func (s *Sampler) ParseWindow(raw string) time.Duration {
	switch raw {
	case "":
		return s.cfg.Window
	case "1d", "24h":
		return 24 * time.Hour
	case "1w":
		return 7 * 24 * time.Hour
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		s.log.Debug("unknown traffic window", "window", raw)
		return s.cfg.Window
	}
	return d
}

// Points exposes the chart resolution so the engine can pass it through.
func (s *Sampler) Points() int { return s.cfg.Points }

// Started is when the first reading arrived, which the diagnostics page uses to
// explain an all-zero chart.
func (s *Sampler) Started() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started
}

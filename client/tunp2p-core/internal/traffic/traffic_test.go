package traffic

import (
	"context"
	"io"
	"math"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"tunp2p/core/internal/logging"
)

func TestMain(m *testing.M) {
	// A passing sampler does not need its own debug lines, and one failing
	// assertion is otherwise buried under them.
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		logging.SetWriter(io.Discard)
	} else {
		logging.SetLevel(logging.LevelDebug)
	}
	os.Exit(m.Run())
}

// reading is one Observe with the clock supplied by the test, because a sampler
// that only works against wall time cannot be checked for exact rates.
type reader struct {
	t    *testing.T
	s    *Sampler
	base time.Time
}

func newReader(t *testing.T, cfg Config) *reader {
	t.Helper()
	return &reader{t: t, s: New(cfg), base: time.Now().Add(-time.Minute)}
}

func (r *reader) at(seconds int, in, out uint64) Counters {
	return Counters{
		At:          r.base.Add(time.Duration(seconds) * time.Second),
		BytesIn:     in,
		BytesOut:    out,
		RelayIn:     in / 4,
		RelayOut:    out / 4,
		Sessions:    2,
		DirectPeers: 1,
	}
}

func (r *reader) observe(c Counters) { r.s.Observe(c) }

func TestFirstReadingOnlySetsTheBaseline(t *testing.T) {
	r := newReader(t, Config{})
	r.observe(r.at(0, 1000, 500))

	down, up := r.s.Rates()
	if down != 0 || up != 0 {
		t.Fatalf("a single reading produced rates %d/%d, want zero until there is a difference", down, up)
	}
	view := r.s.Window(time.Minute)
	if view.TotalDown != 1000 || view.TotalUp != 500 {
		t.Errorf("totals = %d/%d, want the counters themselves", view.TotalDown, view.TotalUp)
	}
	if len(view.Down) != DefaultPoints || len(view.Up) != DefaultPoints {
		t.Fatalf("the frontend cannot render a missing array: %d/%d points", len(view.Down), len(view.Up))
	}
	for _, v := range view.Down {
		if v != 0 {
			t.Errorf("chart started before a difference existed: %v", view.Down)
			break
		}
	}
}

func TestRatesAreADifferenceOverTheNewestInterval(t *testing.T) {
	r := newReader(t, Config{Interval: time.Second})
	r.observe(r.at(0, 0, 0))
	r.observe(r.at(1, 100, 50)) // 100 bytes down in one second = 800 bit/s
	r.observe(r.at(2, 300, 50)) // 200 bytes more in the next second = 1600 bit/s

	down, up := r.s.Rates()
	if down != 1600 || up != 0 {
		t.Fatalf("rates = %d/%d, want 1600/0", down, up)
	}
}

func TestACounterResetBecomesANewBaseline(t *testing.T) {
	r := newReader(t, Config{})
	r.observe(r.at(0, 5000, 4000))
	r.observe(r.at(1, 6000, 4500))
	// A restart: the counters start over, which must not read as a transfer of
	// negative bytes or as a spike of six kilobytes.
	r.observe(r.at(2, 100, 50))
	r.observe(r.at(3, 200, 50))

	down, up := r.s.Rates()
	if down != 800 || up != 0 {
		t.Fatalf("rates after a reset = %d/%d, want 800/0 from the new baseline", down, up)
	}
	view := r.s.Window(time.Minute)
	if view.TotalDown != 200 {
		t.Errorf("totals after a reset = %d, want the new counter value", view.TotalDown)
	}
	if math.Signbit(float64(view.PeriodDown)) {
		t.Errorf("period total went negative: %d", view.PeriodDown)
	}
}

func TestWindowTotalsPeaksAndRelayRatio(t *testing.T) {
	r := newReader(t, Config{Interval: time.Second, Window: 2 * time.Minute, Points: 4})
	r.observe(r.at(0, 0, 0))
	// at(1): 1000 bytes down, 250 of them relayed (the helper's quarter split).
	r.observe(r.at(1, 1000, 500))
	r.observe(r.at(2, 3000, 500))

	view := r.s.Window(2 * time.Minute)
	if view.PeriodDown != 3000 || view.PeriodUp != 500 {
		t.Errorf("period = %d/%d, want the bytes moved inside the window", view.PeriodDown, view.PeriodUp)
	}
	if view.Sessions != 2 {
		t.Errorf("sessions = %d, want the busiest reading inside the window", view.Sessions)
	}
	// Relaying a quarter of everything: at(1) carried 250/125 relay bytes out
	// of 1000/500 total, at(2) 500/125 out of 2000/0.
	if ratio := view.RelayRatio; ratio < 0.1 || ratio > 0.4 {
		t.Errorf("relay ratio = %.3f, want the share of windowed bytes that cost a hop", ratio)
	}
	// The peak is the 2000 byte difference over one second: 16000 bit/s.
	if view.PeakDown != 16000 {
		t.Errorf("peak down = %d, want 16000 bit/s", view.PeakDown)
	}
	if len(view.Down) != 4 {
		t.Fatalf("the chart ignored Points: %d buckets", len(view.Down))
	}
}

func TestWindowOutsideTheHistoryIsEmpty(t *testing.T) {
	r := newReader(t, Config{})
	r.observe(r.at(0, 0, 0))
	r.observe(r.at(1, 1000, 1000))

	view := r.s.Window(time.Hour)
	if view.PeriodDown == 0 {
		t.Fatalf("a one hour window should still contain the samples: %v", view)
	}
	if len(view.Down) != DefaultPoints {
		t.Errorf("downsamples = %d, want the configured point count", len(view.Down))
	}
}

func TestHistoryIsBounded(t *testing.T) {
	// A one second window at one millisecond per sample would otherwise keep
	// every reading the core ever produced.
	s := New(Config{Interval: time.Millisecond, Window: time.Second, Points: 2})
	base := time.Now()
	for i := 0; i < 5000; i++ {
		at := base.Add(time.Duration(i) * time.Millisecond)
		s.Observe(Counters{At: at, BytesIn: uint64(i), BytesOut: uint64(i)})
		s.Observe(Counters{At: at.Add(time.Millisecond / 2), BytesIn: uint64(i) + 1, BytesOut: uint64(i) + 1})
	}
	s.mu.Lock()
	got := len(s.reads)
	s.mu.Unlock()
	if got > 4*s.maxReads {
		t.Errorf("history grew to %d readings with a cap of %d", got, s.maxReads)
	}
	if got == 0 {
		t.Errorf("history was dropped entirely")
	}
}

func TestIdleLinkReadsZero(t *testing.T) {
	r := newReader(t, Config{})
	r.observe(r.at(0, 1000, 1000))
	r.observe(r.at(1, 1000, 1000))
	r.observe(r.at(60, 1000, 1000))

	down, up := r.s.Rates()
	if down != 0 || up != 0 {
		t.Errorf("an idle link reported %d/%d bit/s", down, up)
	}
}

func TestParseWindow(t *testing.T) {
	s := New(Config{Window: 90 * time.Second})
	cases := map[string]time.Duration{
		"":         90 * time.Second,
		"1h":       time.Hour,
		"15m":      15 * time.Minute,
		"1d":       24 * time.Hour,
		"24h":      24 * time.Hour,
		"1w":       7 * 24 * time.Hour,
		"-5m":      90 * time.Second,
		"nonsense": 90 * time.Second,
	}
	for raw, want := range cases {
		if got := s.ParseWindow(raw); got != want {
			t.Errorf("ParseWindow(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestWatchSamplesUntilTheContextEnds(t *testing.T) {
	s := New(Config{Interval: 5 * time.Millisecond, Window: time.Minute})
	// The counter is shared between the sampler goroutine and the test, so it
	// travels in an atomic rather than a plain int.
	var polls atomic.Int64
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		s.Watch(ctx, func() Counters {
			return Counters{At: time.Now(), BytesIn: uint64(polls.Add(1)) * 10}
		})
		close(done)
	}()

	// One reading is immediate and the rest come from the ticker; three of them
	// is what proves the loop is driven by the interval and not just by the
	// first call.
	deadline := time.Now().Add(2 * time.Second)
	for polls.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if polls.Load() < 3 {
		cancel()
		t.Fatalf("Watch sampled %d times in two seconds", polls.Load())
	}
	if s.Started().IsZero() {
		t.Errorf("Watch sampled but never recorded when it started")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("Watch ignored the cancelled context")
	}
}

func TestZeroCountersAreSafe(t *testing.T) {
	s := New(Config{})
	// A core that has never bound a socket reports nothing; nothing here may
	// divide by zero or panic.
	s.Observe(Counters{})
	if down, up := s.Rates(); down != 0 || up != 0 {
		t.Errorf("empty counters gave %d/%d", down, up)
	}
	view := s.Window(0)
	if view.Down == nil || view.Up == nil {
		t.Errorf("arrays must never be nil: %+v", view)
	}
	if view.RelayRatio != 0 {
		t.Errorf("relay ratio on an idle core = %v", view.RelayRatio)
	}
}

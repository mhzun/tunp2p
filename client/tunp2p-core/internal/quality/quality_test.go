package quality

import (
	"io"
	"os"
	"testing"
	"time"

	"tunp2p/core/internal/logging"
	"tunp2p/core/internal/netcore"
)

func TestMain(m *testing.M) {
	if os.Getenv("TUNP2P_TEST_LOG") == "" {
		logging.SetWriter(io.Discard)
	} else {
		logging.SetLevel(logging.LevelDebug)
	}
	os.Exit(m.Run())
}

// clock lets a test move through a window without sleeping.
type clock struct{ now time.Time }

// nowFunc hands out the fake clock in the shape Tracker expects.
func (c *clock) nowFunc() func() time.Time {
	return func() time.Time { return c.now }
}

func snapshot(id string, rttMS int64) netcore.Snapshot {
	return netcore.Snapshot{
		ID:       id,
		Path:     netcore.PathPunched,
		Link:     netcore.LinkDirect,
		Online:   true,
		RTTMS:    rttMS,
		RTTUS:    rttMS * 1000,
		Nickname: id + "-nick",
	}
}

func newTracker(t *testing.T, history int) (*Tracker, *clock) {
	t.Helper()
	clk := &clock{now: time.Now()}
	tracker := New(Config{History: history})
	tracker.now = clk.nowFunc()
	return tracker, clk
}

func TestUnknownPeerHasNoWindow(t *testing.T) {
	tracker, _ := newTracker(t, 10)
	if _, ok := tracker.Peer("M-nope"); ok {
		t.Fatalf("a peer that was never observed reported a window")
	}
	if got := tracker.Points("M-nope"); len(got) != 0 {
		t.Errorf("points = %v, want an empty slice rather than nil", got)
	}
}

func TestWindowAveragesSpreadAndLoss(t *testing.T) {
	tracker, clk := newTracker(t, 10)
	for _, rtt := range []int64{20, 40, 60, 80} {
		clk.now = clk.now.Add(time.Second)
		s := snapshot("M-1", rtt)
		s.JitterMS = 5
		s.LossPct = 1.5
		tracker.Observe([]netcore.Snapshot{s})
	}

	peer, ok := tracker.Peer("M-1")
	if !ok {
		t.Fatalf("peer vanished")
	}
	if peer.Samples != 4 {
		t.Errorf("samples = %d, want 4", peer.Samples)
	}
	if peer.RTTMS != 50 {
		t.Errorf("average rtt = %d ms, want 50", peer.RTTMS)
	}
	if peer.RTTMinMS != 20 || peer.RTTMaxMS != 80 {
		t.Errorf("spread = %d..%d, want 20..80", peer.RTTMinMS, peer.RTTMaxMS)
	}
	if peer.JitterMS != 5 || peer.LossPct != 1.5 {
		t.Errorf("jitter/loss = %d/%v", peer.JitterMS, peer.LossPct)
	}
	if peer.Nickname != "M-1-nick" || peer.Path != string(netcore.PathPunched) {
		t.Errorf("identity fields = %q %q", peer.Nickname, peer.Path)
	}
}

func TestHistoryIsBoundedToTheWindow(t *testing.T) {
	tracker, clk := newTracker(t, 5)
	for i := 0; i < 50; i++ {
		clk.now = clk.now.Add(time.Second)
		tracker.Observe([]netcore.Snapshot{snapshot("M-1", int64(i))})
	}
	peer, _ := tracker.Peer("M-1")
	if peer.Samples != 5 {
		t.Fatalf("window holds %d samples, want the configured 5", peer.Samples)
	}
	// The last five readings are 45..49, so the average is 47.
	if peer.RTTMS != 47 {
		t.Errorf("average = %d, want the newest five readings", peer.RTTMS)
	}
	if got := tracker.Points("M-1")[0].RTTMS; got != 45 {
		t.Errorf("oldest retained sample is %d ms, want 45", got)
	}
}

func TestSubMillisecondPeerIsNotZero(t *testing.T) {
	tracker, clk := newTracker(t, 10)
	for i := 0; i < 3; i++ {
		clk.now = clk.now.Add(time.Second)
		s := snapshot("M-1", 0)
		s.RTTUS = 420
		tracker.Observe([]netcore.Snapshot{s})
	}
	peer, _ := tracker.Peer("M-1")
	if peer.RTTUS != 420 {
		t.Errorf("rtt_us = %d, want the smoothed microsecond sample", peer.RTTUS)
	}
	if peer.RTTMS != 1 {
		t.Errorf("rtt_ms = %d, want a live sub-millisecond peer to round to 1", peer.RTTMS)
	}
}

func TestOfflinePeerDoesNotFillTheWindow(t *testing.T) {
	tracker, clk := newTracker(t, 10)
	clk.now = clk.now.Add(time.Second)
	tracker.Observe([]netcore.Snapshot{snapshot("M-1", 30)})

	// Punching in progress: online is false and there is no session key yet, so
	// the zero round trip must not be averaged in.
	off := snapshot("M-1", 0)
	off.Online = false
	off.RTTUS = 0
	clk.now = clk.now.Add(time.Second)
	tracker.Observe([]netcore.Snapshot{off})

	peer, _ := tracker.Peer("M-1")
	if peer.Samples != 1 {
		t.Errorf("samples = %d, want only the reading that had a session", peer.Samples)
	}
	if peer.RTTMS != 30 {
		t.Errorf("average = %d, want the one real sample", peer.RTTMS)
	}
	if peer.Online {
		t.Errorf("peer still marked online")
	}
}

func TestPathChangesAreCountedOnce(t *testing.T) {
	tracker, clk := newTracker(t, 20)
	paths := []netcore.Path{netcore.PathPunched, netcore.PathPunched, netcore.PathLAN, netcore.PathLAN, netcore.PathRelay}
	for _, path := range paths {
		clk.now = clk.now.Add(time.Second)
		s := snapshot("M-1", 40)
		s.Path = path
		s.Link = netcore.LinkDirect
		if path == netcore.PathRelay {
			s.Link = netcore.LinkRelay
		}
		tracker.Observe([]netcore.Snapshot{s})
	}

	peer, _ := tracker.Peer("M-1")
	if peer.PathChanges != 2 {
		t.Errorf("path changes = %d, want punched→lan→relay", peer.PathChanges)
	}
	if peer.Path != string(netcore.PathRelay) || peer.Link != string(netcore.LinkRelay) {
		t.Errorf("current path/link = %q/%q", peer.Path, peer.Link)
	}
	if peer.Flapping {
		t.Errorf("two changes is not flapping yet")
	}
}

func TestFlappingNeedsAThreshold(t *testing.T) {
	tracker, clk := newTracker(t, 40)
	for i := 0; i < 6; i++ {
		clk.now = clk.now.Add(time.Second)
		s := snapshot("M-1", 40)
		if i%2 == 0 {
			s.Path = netcore.PathLAN
		} else {
			s.Path = netcore.PathPunched
		}
		tracker.Observe([]netcore.Snapshot{s})
	}
	peer, _ := tracker.Peer("M-1")
	if !peer.Flapping {
		t.Errorf("%d switches were not reported as flapping", peer.PathChanges)
	}
}

func TestSummaryCountsLinksAndTheWorstPeer(t *testing.T) {
	tracker, clk := newTracker(t, 10)
	clk.now = clk.now.Add(time.Second)
	fast := snapshot("M-1", 12)
	slow := snapshot("M-2", 260)
	lossy := snapshot("M-3", 30)
	lossy.LossPct = 7
	relayed := snapshot("M-4", 40)
	relayed.Link = netcore.LinkRelay
	relayed.Path = netcore.PathRelay
	offline := snapshot("M-5", 0)
	offline.Online = false
	tracker.Observe([]netcore.Snapshot{fast, slow, lossy, relayed, offline})

	got := tracker.Summary()
	if got.Peers != 5 {
		t.Errorf("peers = %d, want every tracked member", got.Peers)
	}
	if got.Online != 4 {
		t.Errorf("online = %d, want the offline member excluded", got.Online)
	}
	if got.Direct != 3 || got.Relayed != 1 {
		t.Errorf("direct/relayed = %d/%d, want 3/1", got.Direct, got.Relayed)
	}
	if got.WorstRTTMS != 260 || got.WorstID != "M-2" {
		t.Errorf("worst = %d ms from %q, want 260 from M-2", got.WorstRTTMS, got.WorstID)
	}
	if got.LossyPeers != 1 {
		t.Errorf("lossy peers = %d, want the 7%% one", got.LossyPeers)
	}
	if got.AvgRTTMS == 0 {
		t.Errorf("average rtt missing: %+v", got)
	}
	if grade := got.Grade(); grade == "" {
		t.Errorf("no grade")
	}
}

func TestGradeOfAnEmptyRoom(t *testing.T) {
	tracker, _ := newTracker(t, 10)
	if grade := tracker.Summary().Grade(); grade != "无" {
		t.Errorf("empty room grade = %q, want 无", grade)
	}
}

func TestForgetRemovesAWindow(t *testing.T) {
	tracker, clk := newTracker(t, 10)
	clk.now = clk.now.Add(time.Second)
	tracker.Observe([]netcore.Snapshot{snapshot("M-1", 10), snapshot("M-2", 20)})
	tracker.Forget("M-1")

	if _, ok := tracker.Peer("M-1"); ok {
		t.Errorf("M-1 kept its history after Forget")
	}
	if ids := tracker.IDs(); len(ids) != 1 || ids[0] != "M-2" {
		t.Errorf("tracked ids = %v, want only M-2", ids)
	}
}

func TestStaleWindowsAreDropped(t *testing.T) {
	clk := &clock{now: time.Now()}
	tracker := New(Config{History: 10, Forget: 30 * time.Second})
	tracker.now = clk.nowFunc()

	clk.now = clk.now.Add(time.Second)
	tracker.Observe([]netcore.Snapshot{snapshot("M-1", 10)})
	if ids := tracker.IDs(); len(ids) != 1 {
		t.Fatalf("peer missing before it went stale: %v", ids)
	}

	// The roster no longer mentions the member; the tracker must stop carrying
	// it rather than showing a ghost on the members page.
	for i := 0; i < 40; i++ {
		clk.now = clk.now.Add(time.Second)
		tracker.Observe([]netcore.Snapshot{})
	}
	if ids := tracker.IDs(); len(ids) != 0 {
		t.Errorf("stale windows survived: %v", ids)
	}
}

func TestEmptyIDsAreIgnored(t *testing.T) {
	tracker, clk := newTracker(t, 10)
	clk.now = clk.now.Add(time.Second)
	tracker.Observe([]netcore.Snapshot{{Online: true, RTTMS: 5}, snapshot("M-1", 5)})
	if ids := tracker.IDs(); len(ids) != 1 {
		t.Errorf("tracked ids = %v, want only the peer that has one", ids)
	}
}

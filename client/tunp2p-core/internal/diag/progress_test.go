package diag

import (
	"context"
	"sync"
	"testing"
	"time"
)

// timed counts how many slow probes are in flight at once, which is the only way to
// tell "ran concurrently" from "happened to be fast".
type timed struct {
	*fake
	pause time.Duration

	mu   sync.Mutex
	live int
	peak int
}

func (t *timed) enter() {
	t.mu.Lock()
	t.live++
	if t.live > t.peak {
		t.peak = t.live
	}
	t.mu.Unlock()
}

func (t *timed) leave() {
	t.mu.Lock()
	t.live--
	t.mu.Unlock()
}

func (t *timed) Outbound(ctx context.Context) (Outbound, error) {
	t.enter()
	defer t.leave()
	time.Sleep(t.pause)
	return t.fake.Outbound(ctx)
}

func (t *timed) Peers(ctx context.Context) ([]Peer, error) {
	t.enter()
	defer t.leave()
	time.Sleep(t.pause)
	return t.fake.Peers(ctx)
}

func (t *timed) SMB(ctx context.Context) (SMBState, error) {
	t.enter()
	defer t.leave()
	time.Sleep(t.pause)
	return t.fake.SMB(ctx)
}

func (t *timed) Hosts(ctx context.Context) (HostsState, error) {
	t.enter()
	defer t.leave()
	time.Sleep(t.pause)
	return t.fake.Hosts(ctx)
}

func (t *timed) Firewall(ctx context.Context) (FirewallState, error) {
	t.enter()
	defer t.leave()
	time.Sleep(t.pause)
	return t.fake.Firewall(ctx)
}

// 诊断慢是被投诉过的那一项：探针串行时总耗时是所有探针之和，其中三条要起 PowerShell。
// 这里同时钉住两件事——它们确实并发，以及进度是分波推出来的而不是最后一次性倒出来。
func TestGatherRunsSlowProbesConcurrently(t *testing.T) {
	const pause = 120 * time.Millisecond
	probes := &timed{fake: healthy(), pause: pause}

	start := time.Now()
	checks := New(probes, Config{}).Run(context.Background())
	elapsed := time.Since(start)

	if len(checks) != 9 {
		t.Fatalf("checks = %d, want 9", len(checks))
	}
	if probes.peak < 4 {
		t.Fatalf("慢探针只并发了 %d 条，说明还是串行", probes.peak)
	}
	// 串行要 5×pause；并发应该接近 1×pause，留足 CI 抖动余量
	if elapsed > 3*pause {
		t.Fatalf("总耗时 %v，没有并发的效果（串行约 %v）", elapsed, 5*pause)
	}
}

func TestRunReportsProgressInTwoWaves(t *testing.T) {
	probes := &timed{fake: healthy(), pause: 60 * time.Millisecond}

	var waves [][]Check
	checks := New(probes, Config{}).RunWith(context.Background(), func(rows []Check) {
		waves = append(waves, rows)
	})

	// 骨架 + 两波实数据
	if len(waves) != 3 {
		t.Fatalf("进度回调被调用 %d 次，期望 3（骨架 / 快 / 慢）", len(waves))
	}
	if len(waves[0]) != 9 {
		t.Fatalf("骨架应有 9 行，得到 %d", len(waves[0]))
	}
	for _, c := range waves[0] {
		if c.Status != Pending {
			t.Fatalf("骨架行 %s 状态应为 pending，得到 %s", c.Key, c.Status)
		}
		if c.Title == "" {
			t.Fatalf("骨架行 %s 没有标题，前端只能显示英文 key", c.Key)
		}
	}
	waves = waves[1:]
	got := make([]string, 0, len(waves[0]))
	for _, c := range waves[0] {
		got = append(got, c.Key)
	}
	want := []string{KeyElevation, KeyDriver, KeyAdapter}
	if len(got) != len(want) {
		t.Fatalf("第一波 %d 行 %v，期望 %v", len(got), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第一波第 %d 行 = %s，应为 %s", i, got[i], want[i])
		}
	}
	// 前两波加起来必须等于最终结果，且最终顺序仍是文档约定的那九行
	if len(waves[1]) != 6 {
		t.Fatalf("第二波 %d 行，应为 6", len(waves[1]))
	}
	order := []string{KeyElevation, KeyDriver, KeyAdapter, KeyOutbound, KeySignalling, KeyPeers, KeySMB, KeyHosts, KeyFirewall}
	for i, key := range order {
		if checks[i].Key != key {
			t.Errorf("最终第 %d 行 = %s，应为 %s", i, checks[i].Key, key)
		}
	}
}

// 回调为 nil 是常态（REST 调用不需要进度），不能因此改变结果。
func TestRunWithNilProgressMatchesRun(t *testing.T) {
	plain := healthy()
	if a, b := New(plain, Config{}).Run(context.Background()), New(plain, Config{}).RunWith(context.Background(), nil); len(a) != len(b) {
		t.Fatalf("Run=%d RunWith=%d", len(a), len(b))
	}
}

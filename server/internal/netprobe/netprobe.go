package netprobe

import (
	"runtime"
	"time"
)

// Stats is a lightweight server-side snapshot returned inside diagnose_result.
type Stats struct {
	Timestamp         int64  `json:"timestamp"`
	ServerTime        string `json:"server_time"`
	UptimeSeconds     int64  `json:"uptime_seconds"`
	Goroutines        int    `json:"goroutines"`
	HeapAllocKB       uint64 `json:"heap_alloc_kb"`
	SysMB             uint64 `json:"sys_mb"`
	NumCPU            int    `json:"num_cpu"`
	SignalConnections int    `json:"signal_connections"`
	TotalAllocMB      uint64 `json:"total_alloc_mb"`
	GCCycles          uint32 `json:"gc_cycles"`
}

// Collect samples runtime memory/scheduler counters relative to process start.
func Collect(started time.Time, connections int) Stats {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	now := time.Now().UTC()
	return Stats{
		Timestamp:         now.UnixMilli(),
		ServerTime:        now.Format(time.RFC3339),
		UptimeSeconds:     int64(now.Sub(started).Seconds()),
		Goroutines:        runtime.NumGoroutine(),
		HeapAllocKB:       ms.HeapAlloc / 1024,
		SysMB:             ms.Sys / (1024 * 1024),
		NumCPU:            runtime.NumCPU(),
		SignalConnections: connections,
		TotalAllocMB:      ms.TotalAlloc / (1024 * 1024),
		GCCycles:          ms.NumGC,
	}
}

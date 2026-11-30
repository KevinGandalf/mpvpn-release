package metrics

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"time"
)

// UplinkInfo holds metadata about an uplink for metrics export.
type UplinkInfo struct {
	Name    string
	Healthy bool
	Active  int64
	RTT     time.Duration
	Weight  int
	Counter *Counter
}

// WritePrometheus writes all metrics in Prometheus exposition format.
func WritePrometheus(w io.Writer, global *Counter, uplinks []UplinkInfo, dnsCache int) {
	// Global metrics
	req, in, out, active := global.Snapshot()

	fmt.Fprintf(w, "# HELP mpvpn_requests_total Total number of proxied requests.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_requests_total counter\n")
	fmt.Fprintf(w, "mpvpn_requests_total %d\n", req)

	fmt.Fprintf(w, "# HELP mpvpn_bytes_in_total Total bytes received.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_bytes_in_total counter\n")
	fmt.Fprintf(w, "mpvpn_bytes_in_total %d\n", in)

	fmt.Fprintf(w, "# HELP mpvpn_bytes_out_total Total bytes sent.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_bytes_out_total counter\n")
	fmt.Fprintf(w, "mpvpn_bytes_out_total %d\n", out)

	fmt.Fprintf(w, "# HELP mpvpn_connections_active Current active connections.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_connections_active gauge\n")
	fmt.Fprintf(w, "mpvpn_connections_active %d\n", active)

	fmt.Fprintf(w, "# HELP mpvpn_dns_cache_size Current DNS cache entries.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_dns_cache_size gauge\n")
	fmt.Fprintf(w, "mpvpn_dns_cache_size %d\n", dnsCache)

	// Per-uplink metrics
	fmt.Fprintf(w, "# HELP mpvpn_uplink_healthy Whether the uplink is healthy (1=yes, 0=no).\n")
	fmt.Fprintf(w, "# TYPE mpvpn_uplink_healthy gauge\n")
	for _, u := range uplinks {
		healthy := 0
		if u.Healthy {
			healthy = 1
		}
		fmt.Fprintf(w, "mpvpn_uplink_healthy{name=%q} %d\n", u.Name, healthy)
	}

	fmt.Fprintf(w, "# HELP mpvpn_uplink_active Current active connections per uplink.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_uplink_active gauge\n")
	for _, u := range uplinks {
		fmt.Fprintf(w, "mpvpn_uplink_active{name=%q} %d\n", u.Name, u.Active)
	}

	fmt.Fprintf(w, "# HELP mpvpn_uplink_rtt_seconds RTT to uplink in seconds.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_uplink_rtt_seconds gauge\n")
	for _, u := range uplinks {
		fmt.Fprintf(w, "mpvpn_uplink_rtt_seconds{name=%q} %f\n", u.Name, u.RTT.Seconds())
	}

	fmt.Fprintf(w, "# HELP mpvpn_uplink_requests_total Total requests per uplink.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_uplink_requests_total counter\n")
	for _, u := range uplinks {
		r, _, _, _ := u.Counter.Snapshot()
		fmt.Fprintf(w, "mpvpn_uplink_requests_total{name=%q} %d\n", u.Name, r)
	}

	fmt.Fprintf(w, "# HELP mpvpn_uplink_bytes_in_total Bytes received per uplink.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_uplink_bytes_in_total counter\n")
	for _, u := range uplinks {
		_, bi, _, _ := u.Counter.Snapshot()
		fmt.Fprintf(w, "mpvpn_uplink_bytes_in_total{name=%q} %d\n", u.Name, bi)
	}

	fmt.Fprintf(w, "# HELP mpvpn_uplink_bytes_out_total Bytes sent per uplink.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_uplink_bytes_out_total counter\n")
	for _, u := range uplinks {
		_, _, bo, _ := u.Counter.Snapshot()
		fmt.Fprintf(w, "mpvpn_uplink_bytes_out_total{name=%q} %d\n", u.Name, bo)
	}

	fmt.Fprintf(w, "# HELP mpvpn_uplink_weight Configured weight per uplink.\n")
	fmt.Fprintf(w, "# TYPE mpvpn_uplink_weight gauge\n")
	for _, u := range uplinks {
		fmt.Fprintf(w, "mpvpn_uplink_weight{name=%q} %d\n", u.Name, u.Weight)
	}

	writeProcess(w)
}

// writeProcess exports Go runtime and process figures, so leaks (goroutines,
// heap, file descriptors) show up in monitoring over long runtimes.
func writeProcess(w io.Writer) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(w, "# HELP mpvpn_go_goroutines Number of goroutines.\n# TYPE mpvpn_go_goroutines gauge\n")
	fmt.Fprintf(w, "mpvpn_go_goroutines %d\n", runtime.NumGoroutine())
	fmt.Fprintf(w, "# HELP mpvpn_go_heap_alloc_bytes Bytes of allocated heap objects.\n# TYPE mpvpn_go_heap_alloc_bytes gauge\n")
	fmt.Fprintf(w, "mpvpn_go_heap_alloc_bytes %d\n", ms.HeapAlloc)
	fmt.Fprintf(w, "# HELP mpvpn_go_sys_bytes Bytes of memory obtained from the OS.\n# TYPE mpvpn_go_sys_bytes gauge\n")
	fmt.Fprintf(w, "mpvpn_go_sys_bytes %d\n", ms.Sys)
	fmt.Fprintf(w, "# HELP mpvpn_go_heap_inuse_bytes Bytes in in-use heap spans.\n# TYPE mpvpn_go_heap_inuse_bytes gauge\n")
	fmt.Fprintf(w, "mpvpn_go_heap_inuse_bytes %d\n", ms.HeapInuse)
	fmt.Fprintf(w, "# HELP mpvpn_go_heap_released_bytes Heap bytes returned to the OS.\n# TYPE mpvpn_go_heap_released_bytes gauge\n")
	fmt.Fprintf(w, "mpvpn_go_heap_released_bytes %d\n", ms.HeapReleased)
	fmt.Fprintf(w, "# HELP mpvpn_go_stack_inuse_bytes Bytes in goroutine stacks.\n# TYPE mpvpn_go_stack_inuse_bytes gauge\n")
	fmt.Fprintf(w, "mpvpn_go_stack_inuse_bytes %d\n", ms.StackInuse)
	if fds, err := os.ReadDir("/proc/self/fd"); err == nil {
		fmt.Fprintf(w, "# HELP mpvpn_process_open_fds Open file descriptors.\n# TYPE mpvpn_process_open_fds gauge\n")
		fmt.Fprintf(w, "mpvpn_process_open_fds %d\n", len(fds))
	}
}

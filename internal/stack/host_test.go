package stack

import "testing"

func TestIsIproute2(t *testing.T) {
	if !isIproute2("ip utility, iproute2-v7.0.0") || !isIproute2("ip utility, iproute2-6.1.0, libbpf 1.1.0") {
		t.Fatal("iproute2 not recognised")
	}
	if isIproute2("BusyBox v1.37.0 (2026-01-10 15:38:28 UTC) multi-call binary.") {
		t.Fatal("BusyBox ip must not count as iproute2")
	}
}

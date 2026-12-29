// Package winsys asks Windows which program a connection belongs to.
package winsys

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	getExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
	flushResolver       = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")
)

const (
	tcpOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpOwnerPID    = 1 // UDP_TABLE_OWNER_PID
	listening      = 2 // MIB_TCP_STATE_LISTEN
)

type socket struct {
	local netip.AddrPort
	state uint32 // TCP only
	pid   uint32
}

// table reads the sockets of one kind.
func table(udp, v6 bool) []socket {
	proc, class := getExtendedTCPTable, uintptr(tcpOwnerPIDAll)
	if udp {
		proc, class = getExtendedUDPTable, udpOwnerPID
	}
	family := uintptr(windows.AF_INET)
	if v6 {
		family = windows.AF_INET6
	}
	size := uint32(64 << 10)
	for range 5 { // it can grow between two calls
		b := make([]uint32, size/4+1)
		size = uint32(len(b) * 4)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		if windows.Errno(r) == windows.ERROR_INSUFFICIENT_BUFFER {
			size += 4 << 10
			continue
		}
		if r != 0 {
			return nil
		}
		return parse(b, udp, v6)
	}
	return nil
}

// parse reads MIB_{TCP,UDP}{,6}TABLE_OWNER_PID: a count, then rows of 32-bit
// fields.
func parse(b []uint32, udp, v6 bool) []socket {
	// columns: address, port, state (-1: none), PID, and the row's length
	addr, port, state, pid, width := 1, 2, 0, 5, 6
	switch {
	case udp && v6:
		addr, port, state, pid, width = 0, 5, -1, 6, 7
	case udp:
		addr, port, state, pid, width = 0, 1, -1, 2, 3
	case v6:
		addr, port, state, pid, width = 0, 5, 12, 13, 14
	}
	n := min(int(b[0]), (len(b)-1)/width)
	out := make([]socket, 0, n)
	for i := range n {
		r := b[1+i*width:][:width]
		var a netip.Addr
		if v6 {
			var x [16]byte
			for j := range 4 {
				binary.LittleEndian.PutUint32(x[4*j:], r[addr+j])
			}
			a = netip.AddrFrom16(x).Unmap()
		} else {
			var x [4]byte
			binary.LittleEndian.PutUint32(x[:], r[addr])
			a = netip.AddrFrom4(x)
		}
		p := uint16(r[port])
		s := socket{local: netip.AddrPortFrom(a, p<<8|p>>8), pid: r[pid]}
		if state >= 0 {
			s.state = r[state]
		}
		out = append(out, s)
	}
	return out
}

// Owner returns the path of the program that uses the local address ("" =
// unknown).
func Owner(udp bool, local netip.AddrPort) string {
	for _, v6 := range []bool{false, true} { // programs may use IPv6 sockets for IPv4
		wild := uint32(0)
		for _, s := range table(udp, v6) {
			if s.local.Port() != local.Port() || s.state == listening {
				continue
			}
			if s.local.Addr() == local.Addr() {
				return path(s.pid)
			}
			if s.local.Addr().IsUnspecified() && wild == 0 {
				wild = s.pid
			}
		}
		if wild != 0 {
			return path(wild)
		}
	}
	return ""
}

func path(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	b := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(b))
	if windows.QueryFullProcessImageName(h, 0, &b[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(b[:n])
}

// Programs lists the programs that use the network right now, without those
// of Windows itself.
func Programs() []string {
	pids, out := map[uint32]bool{}, []string{}
	for _, k := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
		for _, s := range table(k[0], k[1]) {
			pids[s.pid] = true
		}
	}
	win, _ := windows.GetSystemWindowsDirectory()
	for pid := range pids {
		p := path(pid)
		if p == "" || strings.HasPrefix(strings.ToLower(p), strings.ToLower(win)+`\`) {
			continue
		}
		if p = p[strings.LastIndexByte(p, '\\')+1:]; !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, p) }) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return out
}

// FlushDNS makes Windows forget the names it looked up: afterwards every
// program asks again, and MPVPN Lite learns which address belongs to which
// name.
func FlushDNS() {
	if flushResolver.Find() == nil {
		flushResolver.Call()
	}
}

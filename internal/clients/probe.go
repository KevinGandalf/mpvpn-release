package clients

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// SocketMark: probes leave like MPVPN's own LAN traffic (main table), the
// same mark as the uplinks' sockets.
const SocketMark = 0x6d7076

// ipNeigh reads the IPv4 neighbour table (`ip -4 neigh show`).
func ipNeigh() []Neighbour {
	ip, err := exec.LookPath("ip")
	if err != nil {
		return nil
	}
	out, err := exec.Command(ip, "-4", "neigh", "show").Output()
	if err != nil {
		return nil
	}
	return parseNeigh(out)
}

func parseNeigh(out []byte) []Neighbour {
	var ns []Neighbour
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil || !a.Is4() {
			continue
		}
		n := Neighbour{IP: a, State: f[len(f)-1]}
		for i := 1; i+1 < len(f); i++ {
			switch f[i] {
			case "dev":
				n.Iface = f[i+1]
			case "lladdr":
				n.MAC = strings.ToLower(f[i+1])
			}
		}
		ns = append(ns, n)
	}
	return ns
}

func markedUDP() (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		_ = c.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, SocketMark) })
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// hosts lists the host addresses of p except self (only for /22 and
// smaller networks: a bigger one is not swept).
func hosts(p netip.Prefix, self netip.Addr) []netip.Addr {
	p = p.Masked()
	if !p.Addr().Is4() || p.Bits() < 22 || p.Bits() > 30 {
		return nil
	}
	var out []netip.Addr
	last := p.Addr()
	for a := p.Addr().Next(); p.Contains(a); a = a.Next() {
		last = a
		if a != self {
			out = append(out, a)
		}
	}
	if len(out) > 0 && out[len(out)-1] == last {
		out = out[:len(out)-1] // broadcast
	}
	return out
}

// probe sweeps the networks (one small UDP packet to the discard port of
// every address makes the kernel resolve it, so quiet devices land in the
// neighbour table) and asks targets plus everything that answered for their
// names over mDNS (unicast to 5353) and NetBIOS (node status, 137).
func probe(ctx context.Context, nets []Network, sweep bool, targets []netip.Addr) map[netip.Addr]NameInfo {
	res := map[netip.Addr]NameInfo{}
	c, err := markedUDP()
	if err != nil {
		return res
	}
	defer c.Close()
	if sweep {
		for _, n := range nets {
			if n.Error != "" {
				continue
			}
			for i, a := range hosts(n.Prefix, n.Self) {
				if ctx.Err() != nil {
					return res
				}
				_, _ = c.WriteToUDPAddrPort([]byte{0}, netip.AddrPortFrom(a, 9))
				if i%16 == 15 {
					time.Sleep(4 * time.Millisecond)
				}
			}
		}
		time.Sleep(2 * time.Second)
		seen := map[netip.Addr]bool{}
		for _, a := range targets {
			seen[a] = true
		}
		for _, nb := range readNeighbours() {
			if online(nb.State) && !seen[nb.IP] {
				targets = append(targets, nb.IP)
			}
		}
	}
	if len(targets) == 0 {
		return res
	}
	in := map[netip.Addr]bool{}
	for _, n := range nets {
		for _, a := range targets {
			if n.Prefix.Contains(a) && a != n.Self {
				in[a] = true
			}
		}
	}
	svcQ := mdnsQuery("_services._dns-sd._udp.local.", 1)
	nb := nbstatQuery()
	i := 0
	for a := range in {
		rev, _ := dns.ReverseAddr(a.String())
		_, _ = c.WriteToUDPAddrPort(mdnsQuery(rev, 2), netip.AddrPortFrom(a, 5353))
		_, _ = c.WriteToUDPAddrPort(svcQ, netip.AddrPortFrom(a, 5353))
		_, _ = c.WriteToUDPAddrPort(nb, netip.AddrPortFrom(a, 137))
		if i++; i%16 == 0 {
			time.Sleep(4 * time.Millisecond)
		}
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	buf := make([]byte, 9000)
	for ctx.Err() == nil {
		_ = c.SetReadDeadline(deadline)
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		src := from.Addr().Unmap()
		if !in[src] {
			continue
		}
		info := res[src]
		switch from.Port() {
		case 5353:
			mergeMDNS(&info, buf[:n])
		case 137:
			if name := parseNBStat(buf[:n]); name != "" {
				info.NetBIOS = name
			}
		}
		res[src] = info
	}
	return res
}

func mdnsQuery(name string, id uint16) []byte {
	m := new(dns.Msg)
	m.Id = id
	m.Question = []dns.Question{{Name: name, Qtype: dns.TypePTR, Qclass: dns.ClassINET}}
	b, _ := m.Pack()
	return b
}

func mergeMDNS(info *NameInfo, b []byte) {
	m := new(dns.Msg)
	if m.Unpack(b) != nil {
		return
	}
	svcs := map[string]bool{}
	for _, s := range info.Services {
		svcs[s] = true
	}
	for _, rr := range append(m.Answer, m.Extra...) {
		p, ok := rr.(*dns.PTR)
		if !ok {
			continue
		}
		name := strings.ToLower(p.Hdr.Name)
		switch {
		case strings.HasSuffix(name, ".in-addr.arpa."):
			info.MDNS = strings.TrimSuffix(p.Ptr, ".")
		case name == "_services._dns-sd._udp.local.":
			s := strings.TrimSuffix(strings.TrimSuffix(p.Ptr, "."), ".local")
			if s != "" && !svcs[s] && len(svcs) < 32 {
				svcs[s] = true
			}
		}
	}
	info.Services = info.Services[:0]
	for s := range svcs {
		info.Services = append(info.Services, s)
	}
	sort.Strings(info.Services)
}

// nbstatQuery is a NetBIOS node status request for "*".
func nbstatQuery() []byte {
	b := []byte{0x4d, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20}
	name := make([]byte, 16)
	name[0] = '*'
	for _, c := range name {
		b = append(b, 'A'+c>>4, 'A'+c&0x0f)
	}
	return append(b, 0, 0, 0x21, 0, 1)
}

// parseNBStat returns the workstation name (suffix 0x00, unique) of a node
// status response.
func parseNBStat(b []byte) string {
	const off = 12 + 34 + 10
	if len(b) < off+1 || b[off-10-34] != 0x20 {
		return ""
	}
	if binary.BigEndian.Uint16(b[off-10:]) != 0x21 {
		return ""
	}
	n := int(b[off])
	p := off + 1
	for i := 0; i < n && p+18 <= len(b); i, p = i+1, p+18 {
		suffix := b[p+15]
		flags := binary.BigEndian.Uint16(b[p+16:])
		if suffix == 0x00 && flags&0x8000 == 0 {
			name := strings.TrimRight(string(b[p:p+15]), " \x00")
			if name != "" && name != "*" {
				return name
			}
		}
	}
	return ""
}

package ipv6ra

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/clients"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// maxRouters bounds the list: anyone in the LAN can send advertisements.
const maxRouters = 16

// Watcher listens for router advertisements in the given networks.
type Watcher struct {
	nets func() []clients.Network

	mu      sync.Mutex
	sock    *os.File
	err     string
	joined  map[int]bool
	routers map[string]Router // iface|MAC
}

// New makes a watcher for the networks nets reports (LAN and VLANs).
func New(nets func() []clients.Network) *Watcher {
	return &Watcher{nets: nets, joined: map[int]bool{}, routers: map[string]Router{}}
}

// Run listens until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	f, err := openSocket()
	w.mu.Lock()
	if err != nil {
		w.err = err.Error()
		w.mu.Unlock()
		slog.Warn("ipv6: cannot look for routers that hand out IPv6", "error", err)
		return
	}
	w.sock = f
	w.mu.Unlock()
	w.join()
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	go func() { // interfaces come and go (VLANs)
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				w.join()
			}
		}
	}()
	rc, err := f.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		var n int
		var from unix.Sockaddr
		var rerr error
		if err := rc.Read(func(fd uintptr) bool {
			n, from, rerr = unix.Recvfrom(int(fd), buf, 0)
			return rerr != unix.EAGAIN
		}); err != nil {
			return // closed
		}
		if rerr != nil { // e.g. ENETDOWN when an interface goes away
			time.Sleep(100 * time.Millisecond)
			continue
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || (ll.Pkttype != unix.PACKET_MULTICAST && ll.Pkttype != unix.PACKET_HOST) || int(ll.Halen) > len(ll.Addr) {
			continue // others: frames of VLANs this host is not in, own packets
		}
		if a, ok := parse(buf[:n]); ok {
			w.handle(a, ll.Ifindex, net.HardwareAddr(ll.Addr[:ll.Halen]).String(), time.Now())
		}
	}
}

func openSocket() (*os.File, error) {
	// protocol 0: nothing is received before the filter is in place
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	prog, err := bpf.Assemble([]bpf.Instruction{ // offsets from the IPv6 header
		bpf.LoadAbsolute{Off: 6, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: protoICMPv6, SkipTrue: 3},
		bpf.LoadAbsolute{Off: ipv6Header, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: typeRA, SkipTrue: 1},
		bpf.RetConstant{Val: 2048},
		bpf.RetConstant{Val: 0},
	})
	if err == nil {
		f := make([]unix.SockFilter, len(prog))
		for i, p := range prog {
			f[i] = unix.SockFilter{Code: p.Op, Jt: p.Jt, Jf: p.Jf, K: p.K}
		}
		err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]})
	}
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IPV6)})
	}
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	return os.NewFile(uintptr(fd), "ipv6ra"), nil
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

// join subscribes the interfaces to the all-nodes multicast address: with
// IPv6 off the kernel does not, and the network card would drop the frames.
func (w *Watcher) join() {
	idx := map[int]bool{}
	for _, n := range w.nets() {
		if i, err := net.InterfaceByName(n.Iface); err == nil {
			idx[i.Index] = true
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.joined {
		if !idx[i] {
			delete(w.joined, i)
		}
	}
	for i := range idx {
		if w.joined[i] {
			continue
		}
		m := unix.PacketMreq{Ifindex: int32(i), Type: unix.PACKET_MR_MULTICAST, Alen: 6, Address: [8]byte{0x33, 0x33, 0, 0, 0, 1}}
		if err := w.control(func(fd int) error {
			return unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &m)
		}); err != nil {
			slog.Debug("ipv6: multicast membership", "ifindex", i, "error", err)
			continue
		}
		w.joined[i] = true
	}
}

// control runs fn on the socket; w.mu is held.
func (w *Watcher) control(fn func(fd int) error) error {
	if w.sock == nil {
		return errors.New("not listening")
	}
	rc, err := w.sock.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

func (w *Watcher) handle(a advert, ifindex int, mac string, now time.Time) {
	ifc, err := net.InterfaceByIndex(ifindex)
	if err != nil {
		return
	}
	for _, n := range w.nets() {
		if n.Iface == ifc.Name {
			w.record(a, n, mac, now)
			return
		}
	}
}

func (w *Watcher) record(a advert, n clients.Network, mac string, now time.Time) {
	key := n.Iface + "|" + mac
	r := Router{MAC: mac, Addr: a.src.String(), Network: n.Name, Iface: n.Iface, VLAN: n.VLAN,
		Internet: a.internet(), DNS: a.dns(), Seen: now, expires: now.Add(a.life())}
	for _, p := range a.prefixes {
		r.Prefixes = append(r.Prefixes, p.String())
	}
	for _, s := range a.rdnss {
		r.Servers = append(r.Servers, s.String())
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.expire(now)
	old, known := w.routers[key]
	if !r.Internet && !r.DNS { // IPv6 was switched off, or it is harmless
		delete(w.routers, key)
		if known {
			slog.Info("ipv6: router no longer hands out IPv6", "router", mac, "network", n.Name, "iface", n.Iface)
		}
		return
	}
	if !known && len(w.routers) >= maxRouters {
		return
	}
	w.routers[key] = r
	if !known || old.Internet != r.Internet || old.DNS != r.DNS {
		slog.Warn("ipv6: a router hands out IPv6 – devices in this network can go past MPVPN; switch IPv6 off in the router (docs/leak-schutz.md)",
			"router", mac, "network", n.Name, "iface", n.Iface, "internet", r.Internet, "dns", r.DNS)
	}
}

func (w *Watcher) expire(now time.Time) {
	for k, r := range w.routers {
		if now.After(r.expires) {
			delete(w.routers, k)
		}
	}
}

// Routers lists the routers seen lately and why the watcher does not work
// ("" = it does).
func (w *Watcher) Routers() ([]Router, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.expire(time.Now())
	out := make([]Router, 0, len(w.routers))
	for _, r := range w.routers {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Iface+out[i].MAC < out[j].Iface+out[j].MAC })
	return out, w.err
}

// Ask sends one router solicitation into every network; routers answer within
// a few seconds. Only on request – by itself the box sends no IPv6 packet.
func (w *Watcher) Ask() error {
	w.join()
	pkt := solicitation()
	w.mu.Lock()
	defer w.mu.Unlock()
	sent := 0
	var last error
	for i := range w.joined {
		to := &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IPV6), Ifindex: i, Halen: 6, Addr: [8]byte{0x33, 0x33, 0, 0, 0, 2}}
		if err := w.control(func(fd int) error { return unix.Sendto(fd, pkt, 0, to) }); err != nil {
			last = err
			continue
		}
		sent++
	}
	switch {
	case sent > 0:
		return nil
	case last != nil:
		return last
	case w.err != "":
		return errors.New(w.err)
	}
	return errors.New("no local network to ask in")
}

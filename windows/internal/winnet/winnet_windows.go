// Package winnet sets up Windows: the virtual network card (Wintun), its
// addresses, routes and DNS server, and it follows the physical network.
package winnet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"
	"github.com/KevinGandalf/mpvpn-win/internal/wfp"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const adapterName = "MPVPN Lite"

var (
	// A fixed GUID: Windows then sees the same network again after every
	// start instead of "Network 27".
	adapterGUID = windows.GUID{Data1: 0x6d707670, Data2: 0x6e4c, Data3: 0x4974, Data4: [8]byte{0x8e, 0x2d, 0x10, 0x53, 0x57, 0x49, 0x4e, 0x01}}

	addr4 = netip.MustParsePrefix("198.18.53.1/30")
	addr6 = netip.MustParsePrefix("fd6d:7076:706e:53::1/126")
	// DNSAddr is answered by the engine, not by a real server.
	DNSAddr = netip.MustParseAddr("198.18.53.2")

	// Two halves instead of a default route: they win against the router's
	// default route, which stays untouched. Networks the PC is directly in
	// (printer, NAS) are more specific and keep working.
	captured = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
	}
)

// Net is the Windows side of a running MPVPN Lite.
type Net struct {
	mu       sync.Mutex
	ourLUID  winipcfg.LUID
	physIdx  uint32
	physLUID winipcfg.LUID
	physName string
	suffix   string
	dns      []netip.Addr
	physAddr netip.Addr
	mode     wfp.Mode
	modeErr  error

	dev  *tun.NativeTun
	ep   *channel.Endpoint
	stop context.CancelFunc
	wg   sync.WaitGroup
	cbs  []winipcfg.ChangeCallback
	poke chan struct{}

	// OnNetwork is called with the domain of the home network.
	OnNetwork func(suffix string)
}

// Start finds the physical network and ties the tunnels to it. Call it before
// tunnels are created.
func Start(onNetwork func(suffix string)) (*Net, error) {
	n := &Net{poke: make(chan struct{}, 1), OnNetwork: onNetwork}
	n.refresh()
	ctx, cancel := context.WithCancel(context.Background())
	n.stop = cancel
	kick := func() {
		select {
		case n.poke <- struct{}{}:
		default:
		}
	}
	if cb, err := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, r *winipcfg.MibIPforwardRow2) {
		if r != nil && r.DestinationPrefix.PrefixLength == 0 {
			kick()
		}
	}); err == nil {
		n.cbs = append(n.cbs, cb)
	}
	if cb, err := winipcfg.RegisterInterfaceChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) { kick() }); err == nil {
		n.cbs = append(n.cbs, cb)
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		t := time.NewTicker(15 * time.Second) // DNS servers change without a callback
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-n.poke:
				// changes come in bursts
				select {
				case <-ctx.Done():
					return
				case <-time.After(300 * time.Millisecond):
				}
			}
			n.refresh()
		}
	}()
	return n, nil
}

// refresh looks for the network card with the best default route.
func (n *Net) refresh() {
	n.mu.Lock()
	our := n.ourLUID
	n.mu.Unlock()
	luid, index, err := defaultRoute(our)
	if err != nil {
		slog.Warn("network: route table", "error", err)
		return
	}
	var dns []netip.Addr
	var name, suffix string
	var addr netip.Addr
	if luid != 0 {
		all, _ := luid.DNS()
		for _, a := range all {
			if a = a.Unmap(); a.Is4() {
				dns = append(dns, a)
			}
		}
		if as, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagDefault); err == nil {
			for _, a := range as {
				if a.LUID == luid {
					name, suffix = a.FriendlyName(), a.DNSSuffix()
					if u := a.FirstUnicastAddress; u != nil {
						addr, _ = netip.AddrFromSlice(u.Address.IP())
						addr = addr.Unmap()
					}
				}
			}
		}
	}
	n.mu.Lock()
	changed := n.physIdx != index || n.physLUID != luid
	dnsChanged := !slices.Equal(n.dns, dns)
	n.physIdx, n.physLUID, n.physName, n.dns, n.suffix, n.physAddr = index, luid, name, dns, suffix, addr
	n.mu.Unlock()
	if dnsChanged {
		uplink.SetPhysicalDNS(dns)
	}
	if changed || !uplinkTied(index) {
		uplink.SetPhysical(index)
	}
	if changed || dnsChanged {
		slog.Info("network: physical connection", "card", name, "index", index, "dns", dns)
		if n.OnNetwork != nil {
			n.OnNetwork(suffix)
		}
	}
}

func uplinkTied(index uint32) bool { i, set := uplink.Physical(); return set && i == index }

func defaultRoute(our winipcfg.LUID) (best winipcfg.LUID, index uint32, err error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return 0, 0, err
	}
	lowest := ^uint64(0)
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength != 0 || r.InterfaceLUID == our {
			continue
		}
		row, err := r.InterfaceLUID.Interface()
		if err != nil || row.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		ip, err := r.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil {
			continue
		}
		if m := uint64(r.Metric) + uint64(ip.Metric); m < lowest {
			lowest, best, index = m, r.InterfaceLUID, r.InterfaceIndex
		}
	}
	return best, index, nil
}

// Open creates the virtual card, without sending any traffic to it yet.
func (n *Net) Open(mtu int) (stack.LinkEndpoint, error) {
	tun.WintunTunnelType = "MPVPN"
	d, err := tun.CreateTUNWithRequestedGUID(adapterName, &adapterGUID, mtu)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, errors.New("Administratorrechte fehlen")
		}
		return nil, fmt.Errorf("virtuelle Netzwerkkarte (Wintun): %w", err)
	}
	n.dev = d.(*tun.NativeTun)
	n.mu.Lock()
	n.ourLUID = winipcfg.LUID(n.dev.LUID())
	n.mu.Unlock()
	n.ep = channel.New(1024, uint32(mtu), "")
	n.pump()
	return n.ep, nil
}

func (n *Net) pump() {
	dev, ep := n.dev, n.ep
	n.wg.Add(2)
	go func() { // PC → engine
		defer n.wg.Done()
		size := dev.BatchSize()
		bufs, sizes := make([][]byte, size), make([]int, size)
		for i := range bufs {
			bufs[i] = make([]byte, 65535)
		}
		for {
			c, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return // closed
			}
			for i := range c {
				if sizes[i] == 0 {
					continue
				}
				p := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(append([]byte(nil), bufs[i][:sizes[i]]...)),
				})
				if bufs[i][0]>>4 == 6 {
					ep.InjectInbound(header.IPv6ProtocolNumber, p)
				} else {
					ep.InjectInbound(header.IPv4ProtocolNumber, p)
				}
				p.DecRef()
			}
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	stop := n.stop
	n.stop = func() { stop(); cancel() }
	go func() { // engine → PC
		defer n.wg.Done()
		for {
			p := ep.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			if _, err := dev.Write([][]byte{v.AsSlice()}, 0); err != nil {
				slog.Debug("tun write", "error", err)
			}
			v.Release()
		}
	}()
}

// Capture sends the PC's traffic into the virtual card. The rules come first:
// with the kill switch there is no moment in which something slips past.
func (n *Net) Capture(mtu int, mode wfp.Mode) error {
	if err := n.Protect(mode); err != nil {
		if mode.Kill {
			return fmt.Errorf("Der Kill-Switch ließ sich nicht einschalten: %w", err)
		}
		slog.Error("DNS guard", "error", err)
	}
	luid := n.ourLUID
	for _, f := range []struct {
		family winipcfg.AddressFamily
		addr   netip.Prefix
	}{{windows.AF_INET, addr4}, {windows.AF_INET6, addr6}} {
		v6 := f.family == windows.AF_INET6
		err := n.configure(luid, f.family, f.addr, mtu)
		if v6 && errors.Is(err, errNoFamily) {
			// IPv6 can be switched off in Windows: then nothing can leak.
			slog.Warn("network: IPv6 is not available on the virtual card", "error", err)
			continue
		}
		if err != nil {
			return err
		}
	}
	if err := patient(5*time.Second, func() error { return luid.SetDNS(windows.AF_INET, []netip.Addr{DNSAddr}, nil) }); err != nil {
		return fmt.Errorf("DNS-Server setzen: %w", err)
	}
	return nil
}

func (n *Net) configure(luid winipcfg.LUID, family winipcfg.AddressFamily, a netip.Prefix, mtu int) error {
	// Windows ties IP to a new card a moment after the card itself exists.
	wait := 10 * time.Second
	if family == windows.AF_INET6 {
		wait = 2 * time.Second // may be switched off for good
	}
	var ipif *winipcfg.MibIPInterfaceRow
	err := patient(wait, func() (err error) { ipif, err = luid.IPInterface(family); return err })
	if err != nil {
		return fmt.Errorf("%w: %w", errNoFamily, err)
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	ipif.NLMTU = uint32(mtu)
	ipif.UseAutomaticMetric = false
	ipif.Metric = 0
	if err := patient(wait, ipif.Set); err != nil {
		return fmt.Errorf("Netzwerkkarte einrichten: %w", err)
	}
	// Routes are added one by one. SetRoutesForFamily would first delete all
	// routes of the card, also those that Windows made for the address: they
	// depend on each other, and it stops with "element not found".
	hop := netip.IPv4Unspecified()
	if !a.Addr().Is4() {
		hop = netip.IPv6Unspecified()
	}
	if err := patient(wait, func() error { return there(luid.AddIPAddress(a)) }); err != nil {
		return fmt.Errorf("Adresse %s setzen: %w", a, err)
	}
	for _, p := range captured {
		if p.Addr().Is4() != a.Addr().Is4() {
			continue
		}
		if err := patient(wait, func() error { return there(luid.AddRoute(p, hop, 0)) }); err != nil {
			return fmt.Errorf("Route %s setzen: %w", p, err)
		}
	}
	return nil
}

var errNoFamily = errors.New("Windows bietet das Protokoll auf der virtuellen Netzwerkkarte nicht an")

// patient repeats f while Windows says that something does not exist yet.
func patient(d time.Duration, f func() error) error {
	for end := time.Now().Add(d); ; time.Sleep(100 * time.Millisecond) {
		if err := f(); !errors.Is(err, windows.ERROR_NOT_FOUND) || time.Now().After(end) {
			return err
		}
	}
}

// there: it is no problem when an address or route exists already.
func there(err error) error {
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return nil
	}
	return err
}

// Protect switches kill switch and DNS guard. If it fails, everything stays as
// it was.
func (n *Net) Protect(mode wfp.Mode) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.modeErr = wfp.Apply(mode, uint64(n.ourLUID))
	if n.modeErr == nil {
		n.mode = mode
		slog.Info("protection", "kill_switch", mode.Kill, "own_network", mode.LAN, "dns", mode.DNS || mode.Kill)
	}
	return n.modeErr
}

// Protection reports what is on, and why the last change failed.
func (n *Net) Protection() (wfp.Mode, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.mode, n.modeErr
}

// Info describes the physical connection.
func (n *Net) Info() (card string, addr netip.Addr, online bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.physName, n.physAddr, n.physIdx != 0
}

// StopCapture removes the virtual card. Its addresses, routes and DNS server
// go with it. Then the rules end, unless keepLock is set: only after that is
// the PC back on its normal connection.
func (n *Net) StopCapture(keepLock bool) {
	if n.dev != nil {
		// Windows does not like a card to go while it has routes. Errors do
		// not matter: whatever is left goes with the card.
		for _, f := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
			n.ourLUID.FlushRoutes(f)
			n.ourLUID.FlushIPAddresses(f)
			n.ourLUID.FlushDNS(f)
		}
		n.dev.Close()
	}
	if keepLock {
		return
	}
	if err := wfp.Release(); err != nil {
		slog.Error("release protection", "error", err)
	}
}

// Close ends everything. Call it after the engine and the tunnels are closed.
func (n *Net) Close() {
	for _, cb := range n.cbs {
		cb.Unregister()
	}
	n.stop()
	n.wg.Wait()
	if n.ep != nil {
		n.ep.Close()
	}
	uplink.ClearPhysical()
	uplink.SetPhysicalDNS(nil)
}

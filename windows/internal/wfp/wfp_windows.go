package wfp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Fixed keys for the kill switch, so that every later start of the program
// finds the rules again. The last byte counts the filters.
var (
	killProvider = windows.GUID{Data1: 0x6d707670, Data2: 0x6b69, Data3: 0x4c6c, Data4: [8]byte{0x9a, 0x01, 0, 0, 0, 0, 0, 1}}
	killSubLayer = windows.GUID{Data1: 0x6d707670, Data2: 0x6b69, Data3: 0x4c6c, Data4: [8]byte{0x9a, 0x02, 0, 0, 0, 0, 0, 1}}
)

func killFilter(i int) windows.GUID {
	return windows.GUID{Data1: 0x6d707670, Data2: 0x6b69, Data3: 0x4c6c, Data4: [8]byte{0x9a, 0x03, 0, 0, 0, 0, 0, byte(i)}}
}

var (
	mu         sync.Mutex
	dnsSession uintptr // Windows drops the DNS guard's rules with it
)

// Apply puts the rules for m in place; luid is our virtual network card (0:
// there is none, nothing gets through). If it
// fails, the rules from before stay.
func Apply(m Mode, luid uint64) error {
	mu.Lock()
	defer mu.Unlock()
	if m.Kill {
		if err := installKill(m, luid); err != nil {
			return err
		}
		closeDNS()
		return nil
	}
	if m.DNS && dnsSession == 0 {
		s, err := installDNS(m, luid)
		if err != nil {
			return err
		}
		dnsSession = s
	}
	if !m.DNS {
		closeDNS()
	}
	return removeKill()
}

// Release removes all rules, also those left by a crash.
func Release() error {
	mu.Lock()
	defer mu.Unlock()
	closeDNS()
	return removeKill()
}

// Locked reports whether the kill switch's rules are in place.
func Locked() (bool, error) {
	mu.Lock()
	defer mu.Unlock()
	s, err := open(false)
	if err != nil {
		return false, err
	}
	defer fwpmEngineClose0(s)
	return exists(s, procFwpmSubLayerGetByKey0, killSubLayer, windows.FWP_E_SUBLAYER_NOT_FOUND)
}

func closeDNS() {
	if dnsSession != 0 {
		fwpmEngineClose0(dnsSession)
		dnsSession = 0
	}
}

func open(dynamic bool) (uintptr, error) {
	d, err := createWtFwpmDisplayData0("MPVPN Lite", "")
	if err != nil {
		return 0, err
	}
	s := wtFwpmSession0{displayData: *d, txnWaitTimeoutInMSec: 10000}
	if dynamic {
		s.flags = cFWPM_SESSION_FLAG_DYNAMIC
	}
	var h uintptr
	if err := fwpmEngineOpen0(nil, cRPC_C_AUTHN_WINNT, nil, &s, unsafe.Pointer(&h)); err != nil {
		return 0, fmt.Errorf("Windows-Filterplattform öffnen: %w", err)
	}
	return h, nil
}

func installDNS(m Mode, luid uint64) (uintptr, error) {
	provider, err := windows.GenerateGUID()
	if err != nil {
		return 0, err
	}
	sub, err := windows.GenerateGUID()
	if err != nil {
		return 0, err
	}
	s, err := open(true)
	if err != nil {
		return 0, err
	}
	err = runTransaction(s, func(s uintptr) error {
		if err := addBase(s, &provider, &sub, true, true); err != nil {
			return err
		}
		return addFilters(s, rulesFor(m), luid, &provider, sub, nil)
	})
	if err != nil {
		fwpmEngineClose0(s)
		return 0, err
	}
	return s, nil
}

func installKill(m Mode, luid uint64) error {
	s, err := open(false)
	if err != nil {
		return err
	}
	defer fwpmEngineClose0(s)
	old, err := killFilters(s)
	if err != nil {
		return err
	}
	hasProvider, err := exists(s, procFwpmProviderGetByKey0, killProvider, windows.FWP_E_PROVIDER_NOT_FOUND)
	if err != nil {
		return err
	}
	hasSub, err := exists(s, procFwpmSubLayerGetByKey0, killSubLayer, windows.FWP_E_SUBLAYER_NOT_FOUND)
	if err != nil {
		return err
	}
	// One transaction: there is no moment without rules.
	return runTransaction(s, func(s uintptr) error {
		for _, k := range old {
			if err := byKey(procFwpmFilterDeleteByKey0, s, k); err != nil {
				return fmt.Errorf("alte Regel löschen: %w", err)
			}
		}
		if err := addBase(s, &killProvider, &killSubLayer, !hasProvider, !hasSub); err != nil {
			return err
		}
		return addFilters(s, rulesFor(m), luid, &killProvider, killSubLayer, killFilter)
	})
}

func removeKill() error {
	s, err := open(false)
	if err != nil {
		return err
	}
	defer fwpmEngineClose0(s)
	old, err := killFilters(s)
	if err != nil {
		return err
	}
	hasProvider, err := exists(s, procFwpmProviderGetByKey0, killProvider, windows.FWP_E_PROVIDER_NOT_FOUND)
	if err != nil {
		return err
	}
	hasSub, err := exists(s, procFwpmSubLayerGetByKey0, killSubLayer, windows.FWP_E_SUBLAYER_NOT_FOUND)
	if err != nil {
		return err
	}
	if len(old) == 0 && !hasProvider && !hasSub {
		return nil
	}
	return runTransaction(s, func(s uintptr) error {
		for _, k := range old {
			if err := byKey(procFwpmFilterDeleteByKey0, s, k); err != nil {
				return fmt.Errorf("Regel löschen: %w", err)
			}
		}
		if hasSub {
			if err := byKey(procFwpmSubLayerDeleteByKey0, s, killSubLayer); err != nil {
				return fmt.Errorf("Regelgruppe löschen: %w", err)
			}
		}
		if hasProvider {
			if err := byKey(procFwpmProviderDeleteByKey0, s, killProvider); err != nil {
				return fmt.Errorf("Anbieter löschen: %w", err)
			}
		}
		return nil
	})
}

// killFilters lists the kill switch's filters that Windows has.
func killFilters(s uintptr) (keys []windows.GUID, err error) {
	for i := range maxFilters {
		ok, err := exists(s, procFwpmFilterGetByKey0, killFilter(i), windows.FWP_E_FILTER_NOT_FOUND)
		if err != nil {
			return nil, err
		}
		if ok {
			keys = append(keys, killFilter(i))
		}
	}
	return keys, nil
}

func addBase(s uintptr, provider, sub *windows.GUID, addProvider, addSub bool) error {
	if addProvider {
		d, err := createWtFwpmDisplayData0("MPVPN Lite", "")
		if err != nil {
			return err
		}
		if err := fwpmProviderAdd0(s, &wtFwpmProvider0{providerKey: *provider, displayData: *d}, 0); err != nil {
			return fmt.Errorf("Anbieter anlegen: %w", err)
		}
	}
	if addSub {
		d, err := createWtFwpmDisplayData0("MPVPN Lite", "Kill-Switch und DNS-Schutz")
		if err != nil {
			return err
		}
		if err := fwpmSubLayerAdd0(s, &wtFwpmSublayer0{subLayerKey: *sub, displayData: *d, providerKey: provider, weight: ^uint16(0)}, 0); err != nil {
			return fmt.Errorf("Regelgruppe anlegen: %w", err)
		}
	}
	return nil
}

func addFilters(s uintptr, rules []rule, luid uint64, provider *windows.GUID, sub windows.GUID, key func(int) windows.GUID) error {
	appID, err := getCurrentProcessAppID()
	if err != nil {
		return fmt.Errorf("Programmkennung: %w", err)
	}
	defer fwpmFreeMemory0(unsafe.Pointer(&appID))
	n := 0
	for _, r := range rules {
		if r.tunnel && luid == 0 {
			continue
		}
		conds, keep := conditions(r, luid, appID)
		d, err := createWtFwpmDisplayData0("MPVPN Lite: "+r.name, "")
		if err != nil {
			return err
		}
		f := wtFwpmFilter0{
			displayData: *d,
			providerKey: provider,
			subLayerKey: sub,
			weight:      filterWeight(r.weight),
			action:      wtFwpmAction0{_type: cFWP_ACTION_BLOCK},
		}
		if r.permit {
			f.action._type = cFWP_ACTION_PERMIT
		}
		if len(conds) > 0 {
			f.numFilterConditions, f.filterCondition = uint32(len(conds)), &conds[0]
		}
		for _, l := range []struct {
			on    bool
			layer windows.GUID
		}{
			{r.v4 && r.dirs&outbound != 0, cFWPM_LAYER_ALE_AUTH_CONNECT_V4},
			{r.v4 && r.dirs&inbound != 0, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4},
			{r.v6 && r.dirs&outbound != 0, cFWPM_LAYER_ALE_AUTH_CONNECT_V6},
			{r.v6 && r.dirs&inbound != 0, cFWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6},
		} {
			if !l.on {
				continue
			}
			f.layerKey = l.layer
			if key != nil {
				if n >= maxFilters {
					return errors.New("zu viele Regeln")
				}
				f.filterKey = key(n)
			}
			n++
			var id uint64
			if err := fwpmFilterAdd0(s, &f, 0, &id); err != nil {
				return fmt.Errorf("Regel „%s“: %w", r.name, err)
			}
		}
		runtime.KeepAlive(conds)
		runtime.KeepAlive(keep)
	}
	return nil
}

// conditions translates a rule. Windows gets some values as addresses; keep
// holds on to them (they are on the heap, so they do not move).
func conditions(r rule, luid uint64, appID *wtFwpByteBlob) (out []wtFwpmFilterCondition0, keep []any) {
	add := func(field windows.GUID, match wtFwpMatchType, typ wtFwpDataType, value uintptr) {
		out = append(out, wtFwpmFilterCondition0{fieldKey: field, matchType: match, conditionValue: wtFwpConditionValue0{_type: typ, value: value}})
	}
	if r.app {
		add(cFWPM_CONDITION_ALE_APP_ID, cFWP_MATCH_EQUAL, cFWP_BYTE_BLOB_TYPE, uintptr(unsafe.Pointer(appID)))
	}
	if r.loopback {
		add(cFWPM_CONDITION_FLAGS, cFWP_MATCH_FLAGS_ALL_SET, cFWP_UINT32, uintptr(cFWP_CONDITION_FLAG_IS_LOOPBACK))
	}
	if r.tunnel {
		p := new(uint64)
		*p = luid
		keep = append(keep, p)
		add(cFWPM_CONDITION_IP_LOCAL_INTERFACE, cFWP_MATCH_EQUAL, cFWP_UINT64, uintptr(unsafe.Pointer(p)))
	}
	for _, x := range r.proto {
		add(cFWPM_CONDITION_IP_PROTOCOL, cFWP_MATCH_EQUAL, cFWP_UINT8, uintptr(x))
	}
	for _, x := range r.local {
		add(cFWPM_CONDITION_IP_LOCAL_PORT, cFWP_MATCH_EQUAL, cFWP_UINT16, uintptr(x))
	}
	for _, x := range r.remote {
		add(cFWPM_CONDITION_IP_REMOTE_PORT, cFWP_MATCH_EQUAL, cFWP_UINT16, uintptr(x))
	}
	for _, x := range r.to {
		if x.Addr().Is4() {
			p := &wtFwpV4AddrAndMask{addr: be32(x.Addr()), mask: ^uint32(0) << (32 - x.Bits())}
			keep = append(keep, p)
			add(cFWPM_CONDITION_IP_REMOTE_ADDRESS, cFWP_MATCH_EQUAL, cFWP_V4_ADDR_MASK, uintptr(unsafe.Pointer(p)))
		} else {
			p := &wtFwpV6AddrAndMask{addr: x.Addr().As16(), prefixLength: uint8(x.Bits())}
			keep = append(keep, p)
			add(cFWPM_CONDITION_IP_REMOTE_ADDRESS, cFWP_MATCH_EQUAL, cFWP_V6_ADDR_MASK, uintptr(unsafe.Pointer(p)))
		}
	}
	return out, keep
}

func be32(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

var (
	procFwpmFilterGetByKey0      = modfwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFwpmSubLayerGetByKey0    = modfwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procFwpmProviderGetByKey0    = modfwpuclnt.NewProc("FwpmProviderGetByKey0")
	procFwpmFilterDeleteByKey0   = modfwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmSubLayerDeleteByKey0 = modfwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmProviderDeleteByKey0 = modfwpuclnt.NewProc("FwpmProviderDeleteByKey0")
)

func byKey(p *windows.LazyProc, s uintptr, key windows.GUID) error {
	if err := p.Find(); err != nil {
		return err
	}
	if r, _, _ := p.Call(s, uintptr(unsafe.Pointer(&key))); r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func exists(s uintptr, p *windows.LazyProc, key windows.GUID, notFound windows.Handle) (bool, error) {
	if err := p.Find(); err != nil {
		return false, err
	}
	var obj unsafe.Pointer
	r, _, _ := p.Call(s, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&obj)))
	switch uint32(r) {
	case 0:
		fwpmFreeMemory0(unsafe.Pointer(&obj))
		return true, nil
	case uint32(notFound):
		return false, nil
	}
	return false, fmt.Errorf("Regeln lesen: %w", syscall.Errno(uint32(r)))
}

func getCurrentProcessAppID() (*wtFwpByteBlob, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	var id *wtFwpByteBlob
	err = fwpmGetAppIdFromFileName0(p, unsafe.Pointer(&id))
	return id, err
}

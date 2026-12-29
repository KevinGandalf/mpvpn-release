package tray

import (
	"bytes"
	"fmt"
	"image/png"
	"log/slog"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/KevinGandalf/mpvpn-win/internal/app"

	"golang.org/x/sys/windows"
)

// Tray is the symbol beside the clock.
type Tray struct {
	App  *app.App
	Open func() error // shows the page in the browser
	Quit func()

	hwnd    uintptr
	created uint32 // message: the taskbar was started again
	icons   [Logo]uintptr
	added   bool
	shown   View
	view    atomic.Pointer[View] // newest state, read on the window's thread
	busy    atomic.Bool
	note    atomic.Pointer[string]
	stop    chan struct{}
	done    chan struct{}
}

const (
	class      = "MPVPN Lite Tray"
	wmCallback = 0x8001 // WM_APP + 1: Windows reports clicks with it
	wmUpdate   = 0x8002
	wmStop     = 0x8003

	wmNull      = 0x0000
	wmDestroy   = 0x0002
	wmClose     = 0x0010
	wmLButtonUp = 0x0202
	wmRButtonUp = 0x0205
	balloonHit  = 0x0405 // NIN_BALLOONUSERCLICK

	nimAdd, nimModify, nimDelete         = 0, 1, 2
	nifMessage, nifIcon, nifTip, nifInfo = 1, 2, 4, 0x10
	niifWarning                          = 2

	mfString, mfGrayed, mfSeparator           = 0, 1, 0x800
	tpmReturnCmd, tpmNoNotify, tpmRightButton = 0x100, 0x80, 2

	cmdOpen = iota + 100
	cmdConnect
	cmdDisconnect
	cmdLock
	cmdQuit
)

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")

	pRegisterClass    = user32.NewProc("RegisterClassExW")
	pCreateWindow     = user32.NewProc("CreateWindowExW")
	pDestroyWindow    = user32.NewProc("DestroyWindow")
	pDefWindowProc    = user32.NewProc("DefWindowProcW")
	pGetMessage       = user32.NewProc("GetMessageW")
	pDispatchMessage  = user32.NewProc("DispatchMessageW")
	pPostMessage      = user32.NewProc("PostMessageW")
	pPostQuitMessage  = user32.NewProc("PostQuitMessage")
	pRegisterMessage  = user32.NewProc("RegisterWindowMessageW")
	pMessageFilter    = user32.NewProc("ChangeWindowMessageFilterEx")
	pGetSystemMetrics = user32.NewProc("GetSystemMetrics")
	pCreateIcon       = user32.NewProc("CreateIconFromResourceEx")
	pDestroyIcon      = user32.NewProc("DestroyIcon")
	pCreatePopupMenu  = user32.NewProc("CreatePopupMenu")
	pAppendMenu       = user32.NewProc("AppendMenuW")
	pSetDefaultItem   = user32.NewProc("SetMenuDefaultItem")
	pTrackPopupMenu   = user32.NewProc("TrackPopupMenu")
	pDestroyMenu      = user32.NewProc("DestroyMenu")
	pGetCursorPos     = user32.NewProc("GetCursorPos")
	pSetForeground    = user32.NewProc("SetForegroundWindow")
	pNotifyIcon       = shell32.NewProc("Shell_NotifyIconW")
)

type wndClassEx struct {
	size, style                        uint32
	wndProc                            uintptr
	clsExtra, wndExtra                 int32
	instance, icon, cursor, background uintptr
	menuName, className                *uint16
	iconSm                             uintptr
}

type point struct{ x, y int32 }

type message struct {
	hwnd           uintptr
	message        uint32
	wParam, lParam uintptr
	time           uint32
	pt             point
	private        uint32
}

// notifyIconData is NOTIFYICONDATAW.
type notifyIconData struct {
	size                       uint32
	hwnd                       uintptr
	id, flags, callbackMessage uint32
	icon                       uintptr
	tip                        [128]uint16
	state, stateMask           uint32
	info                       [256]uint16
	version                    uint32
	infoTitle                  [64]uint16
	infoFlags                  uint32
	guid                       windows.GUID
	balloonIcon                uintptr
}

// Start shows the symbol until Stop.
func (t *Tray) Start() error {
	t.stop, t.done = make(chan struct{}), make(chan struct{})
	ready := make(chan error, 1)
	go func() {
		defer close(t.done)
		runtime.LockOSThread() // a window belongs to one thread
		defer runtime.UnlockOSThread()
		if err := t.create(); err != nil {
			ready <- err
			return
		}
		ready <- nil
		t.loop()
	}()
	if err := <-ready; err != nil {
		return err
	}
	go t.watch()
	return nil
}

// Stop removes the symbol.
func (t *Tray) Stop() {
	close(t.stop)
	pPostMessage.Call(t.hwnd, wmStop, 0, 0)
	select {
	case <-t.done:
	case <-time.After(2 * time.Second):
	}
}

// watch looks at the state, away from the window's thread: that must never
// wait, or the menu hangs.
func (t *Tray) watch() {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		t.update()
		select {
		case <-t.stop:
			return
		case <-tick.C:
		}
	}
}

func (t *Tray) update() {
	v := Look(t.App.Status(), t.busy.Load())
	t.view.Store(&v)
	pPostMessage.Call(t.hwnd, wmUpdate, 0, 0)
}

func (t *Tray) create() error {
	var inst windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &inst); err != nil {
		return err
	}
	name, _ := windows.UTF16PtrFromString(class)
	wc := wndClassEx{wndProc: syscall.NewCallback(t.proc), instance: uintptr(inst), className: name}
	wc.size = uint32(unsafe.Sizeof(wc))
	if r, _, err := pRegisterClass.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("window class: %w", err)
	}
	tc, _ := windows.UTF16PtrFromString("TaskbarCreated")
	r, _, _ := pRegisterMessage.Call(uintptr(unsafe.Pointer(tc)))
	t.created = uint32(r)
	size, _, _ := pGetSystemMetrics.Call(49) // SM_CXSMICON
	if size == 0 {
		size = 16
	}
	for i := range t.icons {
		h, err := makeIcon(Icon(i), int(size))
		if err != nil {
			return err
		}
		t.icons[i] = h
	}
	// A normal window that is never shown: message-only windows do not hear
	// that the taskbar was started again.
	h, _, err := pCreateWindow.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), 0, 0, 0, 0, 0, 0, 0, uintptr(inst), 0)
	if h == 0 {
		return fmt.Errorf("window: %w", err)
	}
	t.hwnd = h
	// The taskbar has fewer rights than this program; let its messages in.
	for _, m := range []uint32{t.created, wmCallback} {
		pMessageFilter.Call(h, uintptr(m), 1, 0)
	}
	return nil
}

func (t *Tray) loop() {
	var m message
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func (t *Tray) proc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmCallback:
		switch uint32(lParam) & 0xffff {
		case wmLButtonUp, balloonHit:
			go t.open()
		case wmRButtonUp:
			t.menu()
		}
		return 0
	case wmUpdate:
		t.show()
		return 0
	case wmStop:
		pDestroyWindow.Call(hwnd)
		return 0
	case wmClose:
		return 0
	case wmDestroy:
		if t.added {
			d := t.data()
			pNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&d)))
		}
		for _, i := range t.icons {
			pDestroyIcon.Call(i)
		}
		pPostQuitMessage.Call(0)
		return 0
	}
	if t.created != 0 && msg == t.created {
		t.added = false
		t.show()
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func (t *Tray) data() (d notifyIconData) {
	d.size = uint32(unsafe.Sizeof(d))
	d.hwnd, d.id = t.hwnd, 1
	return d
}

func put(dst []uint16, s string) {
	u := windows.StringToUTF16(s)
	if len(u) > len(dst) {
		u = append(u[:len(dst)-1], 0)
	}
	copy(dst, u)
}

func (t *Tray) show() {
	v := t.view.Load()
	if v == nil {
		return
	}
	d := t.data()
	d.flags, d.callbackMessage, d.icon = nifMessage|nifIcon|nifTip, wmCallback, t.icons[v.Icon]
	put(d.tip[:], "MPVPN Lite: "+v.Text)
	if !t.added {
		// Fails while the taskbar is still starting; the next update tries again.
		if r, _, _ := pNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&d))); r == 0 {
			return
		}
		t.added = true
	} else if *v != t.shown {
		pNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&d)))
	}
	t.shown = *v
	if n := t.note.Swap(nil); n != nil {
		d := t.data()
		d.flags, d.infoFlags = nifInfo, niifWarning
		put(d.infoTitle[:], "MPVPN Lite")
		put(d.info[:], *n)
		pNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&d)))
	}
}

func (t *Tray) open() {
	if err := t.Open(); err != nil {
		slog.Warn("browser", "error", err)
	}
}

// work runs a slow action; a problem is shown as a notification.
func (t *Tray) work(f func() error) {
	if !t.busy.CompareAndSwap(false, true) {
		return
	}
	go func() {
		t.update()
		err := f()
		if err != nil {
			s := err.Error()
			t.note.Store(&s)
		}
		t.busy.Store(false)
		t.update()
	}()
}

func (t *Tray) menu() {
	v := t.view.Load()
	if v == nil {
		return
	}
	m, _, _ := pCreatePopupMenu.Call()
	if m == 0 {
		return
	}
	defer pDestroyMenu.Call(m)
	add := func(flags, id uintptr, text string) {
		p, _ := windows.UTF16PtrFromString(text)
		pAppendMenu.Call(m, mfString|flags, id, uintptr(unsafe.Pointer(p)))
	}
	line := func() { pAppendMenu.Call(m, mfSeparator, 0, 0) }
	var off uintptr
	if t.busy.Load() {
		off = mfGrayed
	}
	add(mfGrayed, 0, v.Text)
	line()
	add(0, cmdOpen, "MPVPN Lite öffnen")
	pSetDefaultItem.Call(m, cmdOpen, 0)
	if v.Connected {
		add(off, cmdDisconnect, "Trennen")
	} else {
		add(off, cmdConnect, "Verbinden")
	}
	if v.Locked {
		add(off, cmdDisconnect, "Internet freigeben")
	} else {
		add(off, cmdLock, "Internet sperren")
	}
	line()
	add(0, cmdQuit, "Beenden")

	var p point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&p)))
	// Without these two the menu does not close when one clicks elsewhere.
	pSetForeground.Call(t.hwnd)
	id, _, _ := pTrackPopupMenu.Call(m, tpmReturnCmd|tpmNoNotify|tpmRightButton, uintptr(p.x), uintptr(p.y), 0, t.hwnd, 0)
	pPostMessage.Call(t.hwnd, wmNull, 0, 0)
	switch id {
	case cmdOpen:
		go t.open()
	case cmdConnect:
		t.work(t.App.Connect)
	case cmdDisconnect:
		t.work(t.App.Disconnect)
	case cmdLock:
		t.work(t.App.Lock)
	case cmdQuit:
		go t.Quit()
	}
}

// makeIcon hands Windows the icon as PNG, like in an icon file.
func makeIcon(i Icon, size int) (uintptr, error) {
	var b bytes.Buffer
	if err := png.Encode(&b, Draw(i, size)); err != nil {
		return 0, err
	}
	p := b.Bytes()
	h, _, err := pCreateIcon.Call(uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), 1, 0x00030000, uintptr(size), uintptr(size), 0)
	if h == 0 {
		return 0, fmt.Errorf("icon: %w", err)
	}
	return h, nil
}

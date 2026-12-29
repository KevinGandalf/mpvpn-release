package tray

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestMakeIcon lets Windows paint the icons and looks at the colours.
func TestMakeIcon(t *testing.T) {
	gdi := windows.NewLazySystemDLL("gdi32.dll")
	call := func(d *windows.LazyDLL, name string, a ...uintptr) uintptr {
		r, _, _ := d.NewProc(name).Call(a...)
		return r
	}
	const n = 32
	dc := call(gdi, "CreateCompatibleDC", 0)
	defer call(gdi, "DeleteDC", dc)
	head := struct {
		size          uint32
		w, h          int32
		planes, bits  uint16
		rest          [6]uint32
		unusedPalette uint32
	}{size: 40, w: n, h: -n, planes: 1, bits: 32}
	var px *[n * n][4]byte
	bmp := call(gdi, "CreateDIBSection", dc, uintptr(unsafe.Pointer(&head)), 0, uintptr(unsafe.Pointer(&px)), 0, 0)
	if bmp == 0 {
		t.Fatal("no bitmap")
	}
	defer call(gdi, "DeleteObject", bmp)
	call(gdi, "SelectObject", dc, bmp)
	for i, want := range map[Icon][3]byte{Up: {74, 163, 23}, Bad: {38, 38, 219}, Wait: {8, 179, 235}} { // blue, green, red
		h, err := makeIcon(i, n)
		if err != nil {
			t.Fatal(err)
		}
		*px = [n * n][4]byte{}
		if call(user32, "DrawIconEx", dc, 0, 0, h, n, n, 0, 0, 3) == 0 {
			t.Fatal("not painted")
		}
		call(user32, "DestroyIcon", h)
		got := px[22*n+30] // the right edge of the mark, beside its sign
		for k := range want {
			if d := int(got[k]) - int(want[k]); d < -4 || d > 4 {
				t.Errorf("icon %d: colour %v, want %v", i, got, want)
				break
			}
		}
		if px[0][3] != 0 {
			t.Errorf("icon %d: the corner is not clear", i)
		}
	}
}

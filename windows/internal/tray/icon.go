// Package tray shows the symbol beside the clock.
package tray

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"
)

// LogoPNG is the shield of the logo on mpvpn.dev, 96 by 96.
//
//go:embed logo.png
var LogoPNG []byte

var logo = sync.OnceValue(func() image.Image {
	i, err := png.Decode(bytes.NewReader(LogoPNG))
	if err != nil {
		panic(err) // part of the program
	}
	return i
})

// Icon says which symbol to show: the logo with a mark in the corner. The
// marks differ in shape, too, not only in colour.
type Icon int

const (
	Off  Icon = iota // grey logo, a line
	Up               // green, a tick
	Wait             // yellow, empty
	Bad              // red, an exclamation mark
	Logo             // the logo alone: the program's own icon
)

type rgba struct{ r, g, b, a float64 } // 0 to 1, colours multiplied by a

var marks = map[Icon]rgba{Off: {0.42, 0.46, 0.53, 1}, Up: {0.09, 0.64, 0.29, 1}, Wait: {0.92, 0.70, 0.03, 1}, Bad: {0.86, 0.15, 0.15, 1}}

// at reads the logo at a point of the square from 0 to 1, between pixels too.
func at(i image.Image, x, y float64) (c rgba) {
	n := i.Bounds().Dx()
	fx, fy := x*float64(n)-0.5, y*float64(n)-0.5
	x0, y0 := math.Floor(fx), math.Floor(fy)
	for _, d := range [4][2]float64{{0, 0}, {1, 0}, {0, 1}, {1, 1}} {
		w := (1 - math.Abs(fx-x0-d[0])) * (1 - math.Abs(fy-y0-d[1]))
		r, g, b, a := i.At(int(x0+d[0]), int(y0+d[1])).RGBA() // outside: clear
		c.r, c.g, c.b, c.a = c.r+w*float64(r)/65535, c.g+w*float64(g)/65535, c.b+w*float64(b)/65535, c.a+w*float64(a)/65535
	}
	return c
}

func near(x, y, ax, ay, bx, by, r float64) bool {
	t := ((x-ax)*(bx-ax) + (y-ay)*(by-ay)) / ((bx-ax)*(bx-ax) + (by-ay)*(by-ay) + 1e-12)
	t = min(max(t, 0), 1)
	return math.Hypot(x-ax-t*(bx-ax), y-ay-t*(by-ay)) < r
}

// inSign: the white sign of a mark; x and y from -1 to 1 inside the mark.
func inSign(i Icon, x, y float64) bool {
	switch i {
	case Off:
		return near(x, y, -0.5, 0, 0.5, 0, 0.2)
	case Up:
		return near(x, y, -0.48, 0.02, -0.12, 0.38, 0.19) || near(x, y, -0.12, 0.38, 0.52, -0.38, 0.19)
	case Bad:
		return near(x, y, 0, -0.55, 0, 0.08, 0.2) || near(x, y, 0, 0.55, 0, 0.55, 0.22)
	}
	return false
}

func point01(i Icon, x, y float64) rgba {
	if c, ok := marks[i]; ok {
		const r = 0.30
		mx, my := (x-1+r)/r, (y-1+r)/r
		switch d := math.Hypot(mx, my); {
		case d < 1 && inSign(i, mx, my):
			return rgba{1, 1, 1, 1}
		case d < 1:
			return c
		case d < 1.2:
			return rgba{} // a gap keeps mark and logo apart
		}
	}
	c := at(logo(), x, y)
	if i == Off {
		l := 0.3*c.r + 0.59*c.g + 0.11*c.b
		c.r, c.g, c.b = l, l, l
	}
	return c
}

// Draw paints an icon with smooth edges.
func Draw(i Icon, size int) *image.NRGBA {
	const n = 8 // points per pixel and direction
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for py := range size {
		for px := range size {
			var s rgba
			for k := range n * n {
				c := point01(i, (float64(px)+(float64(k%n)+0.5)/n)/float64(size), (float64(py)+(float64(k/n)+0.5)/n)/float64(size))
				s.r, s.g, s.b, s.a = s.r+c.r, s.g+c.g, s.b+c.b, s.a+c.a
			}
			if s.a > 0 {
				b := func(v float64) uint8 { return uint8(min(255, 255*v/s.a+0.5)) }
				img.SetNRGBA(px, py, color.NRGBA{b(s.r), b(s.g), b(s.b), uint8(255*s.a/(n*n) + 0.5)})
			}
		}
	}
	return img
}

// ICO packs an icon in several sizes into a Windows icon file.
func ICO(i Icon, sizes ...int) ([]byte, error) {
	var head, body bytes.Buffer
	le := func(v any) { binary.Write(&head, binary.LittleEndian, v) }
	le([]uint16{0, 1, uint16(len(sizes))})
	for _, s := range sizes {
		var p bytes.Buffer
		if err := png.Encode(&p, Draw(i, s)); err != nil {
			return nil, err
		}
		le([]uint8{uint8(s), uint8(s), 0, 0}) // 256 is written as 0
		le([]uint16{1, 32})
		le([]uint32{uint32(p.Len()), uint32(6 + 16*len(sizes) + body.Len())})
		body.Write(p.Bytes())
	}
	return append(head.Bytes(), body.Bytes()...), nil
}

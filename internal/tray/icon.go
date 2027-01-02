package tray

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
)

// The icon is a disc in the state's colour with a white swoosh, the same
// mark as the sign-in page, an exclamation mark when the user must act, or a
// padlock while locked.
// It is drawn in code, so there are no image files to keep in step.

var kindColours = [...]color.NRGBA{
	KindOK:        {0x2e, 0x9e, 0x5b, 0xff}, // green
	KindBusy:      {0x3b, 0x82, 0xc4, 0xff}, // blue
	KindAttention: {0xd9, 0x48, 0x0f, 0xff}, // orange-red
	KindStopped:   {0x8a, 0x8f, 0x98, 0xff}, // grey
	KindLocked:    {0x5f, 0x65, 0x70, 0xff}, // dark grey
}

// Render draws the icon for kind at size×size pixels.
func Render(kind Kind, size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	bg := kindColours[kind]
	glyph := inSwoosh
	if kind == KindAttention {
		glyph = inExclamation // a tick would say all is well
	}
	if kind == KindLocked {
		glyph = inPadlock
	}
	const ss = 4 // supersampling per axis, for smooth edges
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var discN, swooshN int
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/ss) / float64(size)
					y := (float64(py) + (float64(sy)+0.5)/ss) / float64(size)
					if math.Hypot(x-0.5, y-0.5) <= 0.48 {
						discN++
						if glyph(x, y) {
							swooshN++
						}
					}
				}
			}
			if discN == 0 {
				continue
			}
			// Blend white over the background in proportion to the swoosh
			// coverage; alpha is the disc coverage.
			t := float64(swooshN) / float64(discN)
			mix := func(c uint8) uint8 { return uint8(math.Round(float64(c)*(1-t) + 255*t)) }
			img.SetNRGBA(px, py, color.NRGBA{
				R: mix(bg.R), G: mix(bg.G), B: mix(bg.B),
				A: uint8(math.Round(255 * float64(discN) / (ss * ss))),
			})
		}
	}
	return img
}

// inExclamation reports whether (x, y) is on an exclamation mark: a bar
// with rounded ends, and a dot.
func inExclamation(x, y float64) bool {
	const top, bottom, halfWidth = 0.24, 0.58, 0.075
	cy := math.Max(top, math.Min(bottom, y))
	return math.Hypot(x-0.5, y-cy) <= halfWidth || math.Hypot(x-0.5, y-0.75) <= 0.08
}

// inPadlock reports whether (x, y) is on a closed padlock: a body, and a
// shackle whose ends run down into it.
func inPadlock(x, y float64) bool {
	const top, bottom, halfWidth = 0.46, 0.75, 0.21
	if y >= top && y <= bottom && math.Abs(x-0.5) <= halfWidth {
		return true
	}
	const centre, inner, outer = 0.37, 0.085, 0.155
	r := math.Hypot(x-0.5, math.Min(0, y-centre)) // straight below the centre
	return y < top && r >= inner && r <= outer
}

// The mark, the same brush-stroke tick as the sign-in page: a short
// straight arm into the corner, then a long, gently curved arm out to the
// tip. Points are in the page's 200×120 viewBox, mapped onto the disc by
// markToUnit. corner is the index of the corner point.
var swooshPath, corner = func() ([][2]float64, int) {
	a, b := [2]float64{60, 60}, [2]float64{86, 88}
	c := [3][2]float64{{102, 68}, {124, 38}, {154, 20}}
	pts := [][2]float64{markToUnit(a[0], a[1])}
	const steps = 24
	for i := 0; i <= steps; i++ {
		t := float64(i) / steps
		u := 1 - t
		pts = append(pts, markToUnit(
			u*u*u*b[0]+3*u*u*t*c[0][0]+3*u*t*t*c[1][0]+t*t*t*c[2][0],
			u*u*u*b[1]+3*u*u*t*c[0][1]+3*u*t*t*c[1][1]+t*t*t*c[2][1]))
	}
	return pts, 1
}()

// markToUnit maps the page's tick (x 57–156, y 18–96) to the middle of the
// unit square, leaving room for the disc's edge.
func markToUnit(x, y float64) [2]float64 {
	const scale = 0.58 / 100
	return [2]float64{0.5 + (x-106)*scale, 0.5 + (y-58)*scale + 0.01}
}

// inSwoosh reports whether (x, y), in unit coordinates, is on the tick. As
// on the page it is fullest at the corner, narrower where it starts, and
// tapers along the long arm; the tip stays wide enough to see at 16 pixels.
func inSwoosh(x, y float64) bool {
	const start, full, tip = 0.045, 0.078, 0.03 // half widths
	last := len(swooshPath) - 1
	for i := 1; i < len(swooshPath); i++ {
		a, b := swooshPath[i-1], swooshPath[i]
		dx, dy := b[0]-a[0], b[1]-a[1]
		h := math.Max(0, math.Min(1, ((x-a[0])*dx+(y-a[1])*dy)/(dx*dx+dy*dy)))
		d := math.Hypot(x-(a[0]+h*dx), y-(a[1]+h*dy))
		var halfWidth float64
		if i <= corner {
			halfWidth = start + (full-start)*h
		} else {
			t := (float64(i-1-corner) + h) / float64(last-corner) // 0 at the corner, 1 at the tip
			halfWidth = tip + (full-tip)*math.Pow(1-t, 1.3)
		}
		if d <= halfWidth {
			return true
		}
	}
	return false
}

// PNG returns the icon as a PNG, for Linux trays.
func PNG(kind Kind, size int) []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, Render(kind, size)) // can't fail writing to a buffer
	return b.Bytes()
}

// icoSizes are the sizes in an .ico: Windows picks one for the display's
// scale (16 at 100%, 20, 24, 32 at 200%...).
var icoSizes = []int{16, 20, 24, 32, 48}

// ICO returns the icon as a Windows .ico holding several sizes. Each image is
// a 32-bit BGRA DIB with an AND mask, the format every Windows version reads.
func ICO(kind Kind) []byte {
	return ico(func(size int) *image.NRGBA { return Render(kind, size) })
}

// IconImage returns the icon at one size as Windows' CreateIconFromResourceEx
// takes it: the image inside an .ico.
func IconImage(kind Kind, size int) []byte { return dib(Render(kind, size)) }

// ico builds an .ico from render, at each of icoSizes.
func ico(render func(size int) *image.NRGBA) []byte {
	var images [][]byte
	for _, size := range icoSizes {
		images = append(images, dib(render(size)))
	}
	var b bytes.Buffer
	le := binary.LittleEndian
	_ = binary.Write(&b, le, [3]uint16{0, 1, uint16(len(images))}) // ICONDIR: reserved, type icon, count
	offset := 6 + 16*len(images)
	for i, size := range icoSizes {
		_ = binary.Write(&b, le, struct {
			W, H, Colours, Reserved uint8
			Planes, BitCount        uint16
			Size, Offset            uint32
		}{uint8(size), uint8(size), 0, 0, 1, 32, uint32(len(images[i])), uint32(offset)})
		offset += len(images[i])
	}
	for _, img := range images {
		b.Write(img)
	}
	return b.Bytes()
}

// dib encodes img as an icon DIB: a BITMAPINFOHEADER with double height (XOR
// image plus AND mask), BGRA rows bottom-up, then the 1-bit mask.
func dib(img *image.NRGBA) []byte {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	maskStride := ((w + 31) / 32) * 4
	var b bytes.Buffer
	le := binary.LittleEndian
	_ = binary.Write(&b, le, struct {
		Size                  uint32
		Width, Height         int32
		Planes, BitCount      uint16
		Compression, ImgSize  uint32
		XPPM, YPPM            int32
		ClrUsed, ClrImportant uint32
	}{40, int32(w), int32(2 * h), 1, 32, 0, uint32(w*h*4 + maskStride*h), 0, 0, 0, 0})
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.NRGBAAt(x, y)
			b.Write([]byte{c.B, c.G, c.R, c.A})
		}
	}
	for y := h - 1; y >= 0; y-- {
		row := make([]byte, maskStride)
		for x := 0; x < w; x++ {
			if img.NRGBAAt(x, y).A == 0 {
				row[x/8] |= 0x80 >> (x % 8) // transparent
			}
		}
		b.Write(row)
	}
	return b.Bytes()
}

// Dot is the small status mark beside a menu line: menus are drawn by the
// system, so the text itself can't be coloured.
type Dot int

const (
	DotNone Dot = iota
	DotGood     // green: signed in, a valid certificate
	DotBusy     // blue: working on it, e.g. renewal being retried
	DotBad      // orange-red: needs the user, or not working
	DotOff      // grey: the agent isn't running
)

var dotColours = [...]color.NRGBA{
	DotGood: kindColours[KindOK],
	DotBusy: kindColours[KindBusy],
	DotBad:  kindColours[KindAttention],
	DotOff:  kindColours[KindStopped],
}

// RenderDot draws a status dot, centred, at size×size pixels: a disc a
// little over half the size, so it reads as a mark beside the text.
func RenderDot(d Dot, size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	if d == DotNone {
		return img
	}
	c := dotColours[d]
	const ss = 4
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			n := 0
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/ss) / float64(size)
					y := (float64(py) + (float64(sy)+0.5)/ss) / float64(size)
					if math.Hypot(x-0.5, y-0.5) <= 0.3 {
						n++
					}
				}
			}
			if n > 0 {
				img.SetNRGBA(px, py, color.NRGBA{c.R, c.G, c.B, uint8(math.Round(255 * float64(n) / (ss * ss)))})
			}
		}
	}
	return img
}

// DotPNG returns a status dot as a PNG, for Linux menus.
func DotPNG(d Dot, size int) []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, RenderDot(d, size))
	return b.Bytes()
}

// DotICO returns a status dot as a Windows .ico.
func DotICO(d Dot) []byte {
	return ico(func(size int) *image.NRGBA { return RenderDot(d, size) })
}

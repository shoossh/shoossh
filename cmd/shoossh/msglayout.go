package main

import (
	"strings"
	"unicode/utf8"
)

// placedText is a piece of a message, placed for drawing: its top-left
// corner, relative to the text's.
type placedText struct {
	text string
	bold bool
	x, y int32
}

// layoutMessage wraps m to width, a line every lineH, with measure giving a
// piece's width in its font. Words wrap at spaces; pieces with no space
// between them, such as a bold name and the full stop after it, stay on
// one line. A word wider than a line is broken, so all of it shows. "\n"
// ends a line. It returns the pieces and the height used.
func layoutMessage(m message, width, lineH int32, measure func(s string, bold bool) int32) ([]placedText, int32) {
	// A unit is pieces with no space between them, and what comes before
	// it: a space, line breaks, or nothing at the start.
	type unit struct {
		pieces  []span
		space   bool // a space before it
		breaks  int  // line breaks before it
		spaceIn bool // the space is in bold's font
	}
	var units []unit
	cur := unit{}
	// flush ends the unit; separators seen with no word yet carry on to
	// the next one.
	flush := func() {
		if len(cur.pieces) > 0 {
			units = append(units, cur)
			cur = unit{}
		}
	}
	for _, s := range m {
		text := s.text
		for text != "" {
			i := strings.IndexAny(text, " \n")
			if i < 0 {
				cur.pieces = append(cur.pieces, span{text, s.bold})
				break
			}
			if i > 0 {
				cur.pieces = append(cur.pieces, span{text[:i], s.bold})
			}
			sep := text[i]
			flush()
			if sep == '\n' {
				cur.breaks++
				cur.space = false
			} else if cur.breaks == 0 {
				cur.space, cur.spaceIn = true, s.bold
			}
			text = text[i+1:]
		}
	}
	flush()

	var out []placedText
	var x, y int32
	for _, u := range units {
		if u.breaks > 0 {
			x, y = 0, y+int32(u.breaks)*lineH
		}
		var w int32
		for _, p := range u.pieces {
			w += measure(p.text, p.bold)
		}
		gap := int32(0)
		if u.space && x > 0 {
			gap = measure(" ", u.spaceIn)
		}
		if x > 0 && x+gap+w > width {
			x, y, gap = 0, y+lineH, 0
		}
		x += gap
		for _, p := range u.pieces {
			for w > width && x+measure(p.text, p.bold) > width {
				// Break it where the line ends, always moving on.
				n := 0
				for i, r := range p.text {
					if end := i + utf8.RuneLen(r); x+measure(p.text[:end], p.bold) <= width {
						n = end
					} else {
						break
					}
				}
				if n == 0 && x == 0 {
					_, n = utf8.DecodeRuneInString(p.text)
				}
				if n > 0 {
					out = append(out, placedText{p.text[:n], p.bold, x, y})
					p.text = p.text[n:]
				}
				x, y = 0, y+lineH
			}
			if p.text == "" {
				continue
			}
			out = append(out, placedText{p.text, p.bold, x, y})
			x += measure(p.text, p.bold)
		}
	}
	if len(out) == 0 {
		return nil, 0
	}
	return out, y + lineH
}

// joinWords joins the words of a line that share a font into one piece, so
// they're drawn with the font's own spacing.
func joinWords(words []placedText, measure func(s string, bold bool) int32) []placedText {
	var out []placedText
	var end int32 // where the last word added ends
	for _, w := range words {
		if n := len(out) - 1; n >= 0 && out[n].y == w.y && out[n].bold == w.bold {
			if w.x > end {
				out[n].text += " "
			}
			out[n].text += w.text
		} else {
			next := w
			if n >= 0 && out[n].y == w.y {
				// A run can be wider than its words measured one by one:
				// start after it, with the same gap.
				next.x = max(w.x, out[n].x+measure(out[n].text, out[n].bold)+w.x-end)
			}
			out = append(out, next)
		}
		end = w.x + measure(w.text, w.bold)
	}
	return out
}

// Package textnorm undoes the two tricks that hide text from regex detectors:
// escape sequences left undecoded in serialized tool output (a literal
// backslash-u-200B, or a literal \n glued to the next word) and invisible
// Unicode characters.
//
// Normalized text is only ever an extra view to scan, never a replacement for
// the original: decoding is ambiguous (C:\new contains "\n"), so scanning the
// normalized form alone would trade one blind spot for another.
package textnorm

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// IsInvisible reports whether r is a zero-width or bidirectional-control
// character that can be used to hide or split text.
func IsInvisible(r rune) bool {
	switch r {
	case '\u200B', // Zero Width Space
		'\u200C', // Zero Width Non-Joiner
		'\u200D', // Zero Width Joiner
		'\u200E', // Left-to-Right Mark
		'\u200F', // Right-to-Left Mark
		'\u202A', // Left-to-Right Embedding
		'\u202B', // Right-to-Left Embedding
		'\u202C', // Pop Directional Formatting
		'\u202D', // Left-to-Right Override
		'\u202E', // Right-to-Left Override (RTLO)
		'\u2060', // Word Joiner
		'\u2061', // Function Application
		'\u2062', // Invisible Times
		'\u2063', // Invisible Separator
		'\u2064', // Invisible Plus
		'\uFEFF', // BOM / Zero Width No-Break Space
		'\u00AD', // Soft Hyphen
		'\u034F': // Combining Grapheme Joiner
		return true
	}
	return false
}

func isHidden(r rune) bool {
	return IsInvisible(r) || (unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r')
}

// View is a normalized copy of a source string that remembers which source
// bytes each of its own bytes came from.
type View struct {
	Text   string
	starts []int
	ends   []int
}

// Span maps a non-empty [start, end) byte range of v.Text to the byte range of
// the source string that produced it.
func (v View) Span(start, end int) (srcStart, srcEnd int) {
	return v.starts[start], v.ends[end-1]
}

type viewBuilder struct {
	sb     strings.Builder
	starts []int
	ends   []int
}

func (b *viewBuilder) write(r rune, start, end int) {
	n, _ := b.sb.WriteRune(r)
	for range n {
		b.starts = append(b.starts, start)
		b.ends = append(b.ends, end)
	}
}

func (b *viewBuilder) view() View {
	return View{Text: b.sb.String(), starts: b.starts, ends: b.ends}
}

// Views returns the normalized forms of s worth scanning in addition to s
// itself; it returns nil when normalization changes nothing.
//
// Every view has its escapes decoded. Hidden characters can either split a
// word ("ig<ZWSP>nore") or stand in for the space between two
// ("ignore<ZWSP>previous"), so when any are present there is one view with
// them removed and another with them replaced by spaces.
func Views(s string) []View {
	var removed, spaced viewBuilder
	changed, hidden := false, false
	walk(s, func(r rune, start, end int, escaped bool) {
		changed = changed || escaped
		if isHidden(r) {
			changed, hidden = true, true
			spaced.write(' ', start, end)
			return
		}
		removed.write(r, start, end)
		spaced.write(r, start, end)
	})
	switch {
	case !changed:
		return nil
	case !hidden:
		return []View{removed.view()}
	default:
		return []View{removed.view(), spaced.view()}
	}
}

// Decode returns s with its escape sequences decoded and hidden characters
// left in place.
func Decode(s string) string {
	var sb strings.Builder
	walk(s, func(r rune, _, _ int, _ bool) { sb.WriteRune(r) })
	return sb.String()
}

// StripEscapedInvisible removes escape sequences that encode an invisible
// character and leaves every other byte, including other escapes, untouched.
func StripEscapedInvisible(s string) (stripped string, removed int) {
	var sb strings.Builder
	last := 0
	walk(s, func(r rune, start, end int, escaped bool) {
		if escaped && IsInvisible(r) {
			sb.WriteString(s[last:start])
			last = end
			removed++
		}
	})
	if removed == 0 {
		return s, 0
	}
	sb.WriteString(s[last:])
	return sb.String(), removed
}

// walk calls emit for each decoded rune of s with the source range it came
// from. A whole run of backslashes counts as one escape introducer, so text
// that was serialized several times (\\\\u200B) decodes in a single pass.
func walk(s string, emit func(r rune, start, end int, escaped bool)) {
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			r, n := utf8.DecodeRuneInString(s[i:])
			emit(r, i, i+n, false)
			i += n
			continue
		}
		run := i
		for run < len(s) && s[run] == '\\' {
			run++
		}
		if r, n := decodeEscape(s[run:]); n > 0 {
			emit(r, i, run+n, true)
			i = run + n
			continue
		}
		for ; i < run; i++ {
			emit('\\', i, i+1, false)
		}
	}
}

// decodeEscape decodes the escape body at the start of s (the part after the
// backslashes) and returns the rune and bytes consumed, or n == 0 if s does
// not start with a recognized escape.
func decodeEscape(s string) (r rune, n int) {
	if s == "" {
		return 0, 0
	}
	switch s[0] {
	case 'n':
		return '\n', 1
	case 'r':
		return '\r', 1
	case 't':
		return '\t', 1
	case 'b', 'f', 'v':
		// Whitespace-like controls: a space keeps the word boundary.
		return ' ', 1
	case '"', '\'', '/', '`':
		return rune(s[0]), 1
	case 'x':
		return decodeHexBytes(s)
	case 'U':
		if v, ok := hexRune(s, 1, 8); ok {
			return v, 9
		}
	case 'u':
		return decodeUnicode(s)
	}
	return 0, 0
}

// decodeUnicode handles uXXXX, surrogate pairs, and u{X…}.
func decodeUnicode(s string) (r rune, n int) {
	if strings.HasPrefix(s, "u{") {
		end := strings.IndexByte(s[:min(len(s), 10)], '}')
		if end > 2 {
			if v, ok := hexRune(s, 2, end-2); ok {
				return v, end + 1
			}
		}
		return 0, 0
	}
	hi, ok := hexRune(s, 1, 4)
	if !ok {
		return 0, 0
	}
	if utf16.IsSurrogate(hi) {
		rest := strings.TrimLeft(s[5:], `\`)
		if strings.HasPrefix(rest, "u") {
			if lo, ok := hexRune(rest, 1, 4); ok {
				if pair := utf16.DecodeRune(hi, lo); pair != utf8.RuneError {
					return pair, len(s) - len(rest) + 5
				}
			}
		}
		return utf8.RuneError, 5
	}
	return hi, 5
}

// decodeHexBytes handles xHH, joining consecutive escapes that spell out one
// UTF-8 character (\xe2\x80\x8b, as printed by Python bytes and many shells).
func decodeHexBytes(s string) (r rune, n int) {
	var buf [utf8.UTFMax]byte
	var ends [utf8.UTFMax]int
	count, pos := 0, 0
	for count < utf8.UTFMax {
		v, ok := hexRune(s[pos:], 1, 2)
		if !ok || s[pos] != 'x' {
			break
		}
		pos += 3
		buf[count], ends[count] = byte(v), pos
		count++
		next := strings.TrimLeft(s[pos:], `\`)
		if len(next) == len(s[pos:]) {
			break // next escape must have its own backslash
		}
		pos = len(s) - len(next)
	}
	if count == 0 {
		return 0, 0
	}
	if r, size := utf8.DecodeRune(buf[:count]); r != utf8.RuneError {
		return r, ends[size-1]
	}
	return rune(buf[0]), ends[0]
}

// hexRune parses exactly digits hex digits of s starting at from.
func hexRune(s string, from, digits int) (rune, bool) {
	if len(s) < from+digits {
		return 0, false
	}
	v, err := strconv.ParseUint(s[from:from+digits], 16, 32)
	if err != nil || v > unicode.MaxRune {
		return 0, false
	}
	return rune(v), true
}

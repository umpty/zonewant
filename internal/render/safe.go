// Package render writes a check as text for people or as JSON. Everything that
// is printed passes through here, so that control characters are written out
// and a TXT value is shortened unless the user asks for all of it.
package render

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/check"
)

const (
	shortLimit = 16
	headLimit  = 32
	minHead    = 8
)

// Safe returns text with control characters, invisible characters and bytes
// that are not UTF-8 written out, so that a name or a reply cannot move the
// cursor or hide what is printed.
func Safe(text string) string {
	var out strings.Builder

	for index := 0; index < len(text); {
		char, size := utf8.DecodeRuneInString(text[index:])

		switch {
		case char == utf8.RuneError && size == 1:
			fmt.Fprintf(&out, `\x%02x`, text[index])
		case unicode.IsControl(char) || unicode.Is(unicode.Cf, char) || unicode.Is(unicode.Zl, char) || unicode.Is(unicode.Zp, char):
			fmt.Fprintf(&out, `\u{%x}`, char)
		default:
			out.WriteString(text[index : index+size])
		}

		index += size
	}

	return out.String()
}

// SafeLines does Safe for each line of a text that has several, and keeps the
// line breaks between them.
func SafeLines(text string) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for index, line := range lines {
		lines[index] = Safe(line)
	}

	return strings.Join(lines, "\n")
}

// isPolicy tells whether a TXT value is a public policy, an SPF or a DMARC
// record: it is no secret, and a difference in it has to be read in full.
func isPolicy(inner string) bool {
	lower := strings.ToLower(strings.TrimSpace(inner))

	return strings.HasPrefix(lower, "v=spf1") || strings.HasPrefix(lower, "v=dmarc1")
}

// Value returns how one value is shown. A TXT value is cut after its first
// characters and given a short id, so that two values that start alike can
// still be told apart, unless the options ask for all of it.
func Value(shown check.Shown, options Options) string {
	text, cut := Short(shown, options)
	if cut {
		return text + " #" + shown.Value.ID()
	}

	return text
}

// Short returns the text of a value, cut when it is a long TXT value, and
// whether it was cut.
func Short(shown check.Shown, options Options) (string, bool) {
	text := shown.Value.Text
	if options.ShowTXT || (shown.Type != dns.TypeTXT && shown.Type != dns.TypeSPF) {
		return Safe(text), false
	}

	inner := strings.TrimSuffix(strings.TrimPrefix(text, `"`), `"`)
	if len(inner) <= shortLimit || isPolicy(inner) {
		return Safe(text), false
	}

	head := inner[:shortLimit]
	if cut := strings.Index(inner, "="); cut >= 0 && cut+1 >= minHead && cut+1 <= headLimit {
		head = inner[:cut+1]
	}

	return Safe(`"` + head + `..."`), true
}

func values(list []check.Shown, options Options) string {
	parts := make([]string, len(list))
	for index, shown := range list {
		parts[index] = Value(shown, options)
	}

	return strings.Join(parts, ", ")
}

// Name returns a name as it is shown: relative to the zone.
func Name(name, origin string) string {
	switch {
	case name == origin:
		return "@"
	case strings.HasSuffix(name, "."+origin):
		return Safe(strings.TrimSuffix(name, "."+origin))
	default:
		return Safe(name)
	}
}

// TypeName returns the name of a record type.
func TypeName(kind uint16) string {
	if name, ok := dns.TypeToString[kind]; ok {
		return name
	}

	return fmt.Sprintf("TYPE%d", kind)
}

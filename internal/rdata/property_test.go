package rdata_test

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
	"pgregory.net/rapid"

	"github.com/umpty/zonewant/internal/rdata"
)

func TestTextKeyDoesNotDependOnWhereItIsSplit(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		text := rapid.StringMatching(`[a-zA-Z0-9 =:;._-]{1,200}`).Draw(t, "text")
		cuts := rapid.SliceOfN(rapid.IntRange(0, len(text)), 0, 5).Draw(t, "cuts")

		whole := &dns.TXT{Hdr: dns.RR_Header{Name: "a.test.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{text}}
		split := &dns.TXT{Hdr: whole.Hdr, Txt: splitAt(text, cuts)}

		one, err := rdata.Normalize(whole)
		if err != nil {
			t.Fatalf("whole: %v", err)
		}

		other, err := rdata.Normalize(split)
		if err != nil {
			t.Fatalf("split: %v", err)
		}

		if one.Key != other.Key {
			t.Fatalf("%q split at %v gives another key: %q and %q", text, cuts, one.Key, other.Key)
		}
	})
}

func splitAt(text string, cuts []int) []string {
	var parts []string

	last := 0

	for _, cut := range sortedCuts(cuts) {
		parts = append(parts, text[last:cut])
		last = cut
	}

	return append(parts, text[last:])
}

func sortedCuts(cuts []int) []int {
	out := append([]int(nil), cuts...)

	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}

	return out
}

func TestAddressKeyDoesNotDependOnSpelling(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		raw := rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "address")

		short := &dns.AAAA{Hdr: dns.RR_Header{Name: "a.test.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: raw}

		parsed, err := dns.NewRR("A.TEST. 60 IN AAAA " + strings.ToUpper(short.AAAA.String()))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}

		one, err := rdata.Normalize(short)
		if err != nil {
			t.Fatalf("normalize: %v", err)
		}

		other, err := rdata.Normalize(parsed)
		if err != nil || one.Key != other.Key {
			t.Fatalf("%v: %q and %q (%v)", short.AAAA, one.Key, other.Key, err)
		}
	})
}

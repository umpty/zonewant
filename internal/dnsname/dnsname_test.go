package dnsname_test

import (
	"strings"
	"testing"

	"github.com/umpty/zonewant/internal/dnsname"
)

func TestSpellings(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ left, right string }{
		{`my\032printer.example.com`, `my\ printer.example.com.`},
		{`\119ww.example.com.`, `www.EXAMPLE.com`},
		{`a\.b.example.com.`, `A\046B.example.com.`},
		{`Mixed.Case.`, `mixed.case`},
	} {
		if !dnsname.Same(test.left, test.right) {
			t.Errorf("%q = %q, %q = %q", test.left, dnsname.Canon(test.left), test.right, dnsname.Canon(test.right))
		}
	}

	if dnsname.Same(`a.b.example.com.`, `a\.b.example.com.`) {
		t.Error("a dot inside a label is another name")
	}
}

func TestNotANameComesBackAsItWas(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", 300)

	if got := dnsname.Canon(long + ".Test"); got != long+".test." {
		t.Errorf("Canon = %q", got)
	}
}

package rules_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/rules"
)

const (
	wwwExample = "www.example.com."
	topExample = "example.com."
)

func TestIgnoresNameAndBelow(t *testing.T) {
	t.Parallel()

	set := rules.New(topExample)
	if err := set.Add("_acme-challenge"); err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]bool{
		"_acme-challenge.example.com.":     true,
		"_ACME-challenge.example.com.":     true,
		"x._acme-challenge.example.com.":   true,
		"_acme-challenge.www.example.com.": false,
		wwwExample:                         false,
		"x_acme-challenge.example.com.":    false,
		topExample:                         false,
	} {
		if got := set.Ignored(name, dns.TypeTXT); got != want {
			t.Errorf("Ignored(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestTypedRuleIsExactNameOnly(t *testing.T) {
	t.Parallel()

	set := rules.New(topExample)
	if err := set.Add("@ A"); err != nil {
		t.Fatal(err)
	}

	if !set.Ignored(topExample, dns.TypeA) {
		t.Error("apex A is not ignored")
	}

	for _, test := range []struct {
		name string
		kind uint16
	}{{topExample, dns.TypeMX}, {wwwExample, dns.TypeA}} {
		if set.Ignored(test.name, test.kind) {
			t.Errorf("%s %d is ignored", test.name, test.kind)
		}
	}
}

func TestWildcardLabel(t *testing.T) {
	t.Parallel()

	set := rules.New(topExample)
	if err := set.Add("*._domainkey"); err != nil {
		t.Fatal(err)
	}

	if !set.Ignored("k1._domainkey.example.com.", dns.TypeTXT) || set.Ignored("_domainkey.example.com.", dns.TypeTXT) {
		t.Error("wildcard label matches the wrong names")
	}
}

func TestExists(t *testing.T) {
	t.Parallel()

	set := rules.New(topExample)
	if err := set.Add("any @ A"); err != nil {
		t.Fatal(err)
	}

	if !set.Exists(topExample, dns.TypeA) || set.Exists(topExample, dns.TypeAAAA) || set.Exists(wwwExample, dns.TypeA) {
		t.Error("Exists answers wrong")
	}
}

func TestRefusesWrongLines(t *testing.T) {
	t.Parallel()

	for _, line := range []string{"@", "a b c d", "www NOTATYPE", "any www", "any @ A B", "www..x"} {
		set := rules.New(topExample)
		if err := set.Add(line); err == nil {
			t.Errorf("%q was accepted", line)
		}
	}
}

func TestReadsFile(t *testing.T) {
	t.Parallel()

	set := rules.New(topExample)

	text := "# a comment\n\n_acme-challenge ; managed by others\nany www A\n"
	if err := set.Read(strings.NewReader(text)); err != nil {
		t.Fatal(err)
	}

	if !set.Ignored("_acme-challenge.example.com.", dns.TypeTXT) || !set.Exists(wwwExample, dns.TypeA) {
		t.Error("rules of the file are not used")
	}
}

func TestReadStopsAtTooManyLines(t *testing.T) {
	t.Parallel()

	err := rules.New(topExample).Read(strings.NewReader(strings.Repeat("a\n", 10001)))
	if !errors.Is(err, rules.ErrTooMany) {
		t.Errorf("error = %v", err)
	}
}

func TestReadNamesTheBadLine(t *testing.T) {
	t.Parallel()

	err := rules.New(topExample).Read(strings.NewReader("ok\n@\n"))
	if !errors.Is(err, rules.ErrWholeZone) || !strings.Contains(err.Error(), `"@"`) {
		t.Errorf("error = %v", err)
	}
}

func FuzzAdd(f *testing.F) {
	for _, seed := range []string{"", "@", "www", "www A", "any www A", "*.x", "_acme-challenge.", "a b c", "\x00", "any", "ANY any ANY"} {
		f.Add(seed)
	}

	f.Fuzz(func(_ *testing.T, line string) {
		set := rules.New(topExample)
		if err := set.Add(line); err != nil {
			return
		}

		set.Ignored(wwwExample, dns.TypeA)
		set.Exists(wwwExample, dns.TypeA)
	})
}

func TestAnyRulesCanBeListed(t *testing.T) {
	t.Parallel()

	set := rules.New(topExample)
	if err := set.Add("any www A"); err != nil {
		t.Fatal(err)
	}

	if err := set.Add("any @ MX"); err != nil {
		t.Fatal(err)
	}

	got := set.Any()
	if len(got) != 2 || got[0].Name != wwwExample || got[0].Type != dns.TypeA || got[1].Name != topExample {
		t.Errorf("Any = %+v", got)
	}
}

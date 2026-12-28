package zonefile_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/zonefile"
)

func parse(t *testing.T, text string) *zonefile.Zone {
	t.Helper()

	zone, err := zonefile.Parse([]byte(text), "example.com.zone", "example.com.")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	return zone
}

func names(zone *zonefile.Zone) []string {
	out := make([]string, 0, len(zone.Records))
	for _, record := range zone.Records {
		out = append(out, record.Name+" "+dns.TypeToString[record.Type]+" "+record.Value.Text)
	}

	return out
}

func TestReadsRFC1035Forms(t *testing.T) {
	t.Parallel()

	zone := parse(t, `
$TTL 300
$ORIGIN example.com.
@ IN SOA ns1 host (
    1 ; serial
    3600 600 86400 300 )
        IN NS ns1
        IN NS ns2.example.net.
www     IN A 192.0.2.1
        IN AAAA 2001:DB8::1
mail    IN MX 10 mx
sub.dom IN TXT "one" "two"
`)

	want := []string{
		"example.com. NS ns1.example.com.",
		"example.com. NS ns2.example.net.",
		"www.example.com. A 192.0.2.1",
		"www.example.com. AAAA 2001:db8::1",
		"mail.example.com. MX 10 mx.example.com.",
		`sub.dom.example.com. TXT "onetwo"`,
	}

	if got := names(zone); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("records = %q, want %q", got, want)
	}

	if zone.SOA != 1 {
		t.Errorf("SOA = %d, want 1", zone.SOA)
	}
}

func TestRefusesInclude(t *testing.T) {
	t.Parallel()

	_, err := zonefile.Parse([]byte("$INCLUDE /etc/passwd\n"), "example.com.zone", "example.com.")
	if !errors.Is(err, zonefile.ErrInclude) {
		t.Errorf("error = %v, want %v", err, zonefile.ErrInclude)
	}
}

func TestRefusesRecordsOutsideTheZone(t *testing.T) {
	t.Parallel()

	_, err := zonefile.Parse([]byte("www.other.org. IN A 192.0.2.1\n"), "example.com.zone", "example.com.")
	if !errors.Is(err, zonefile.ErrOutside) {
		t.Errorf("error = %v, want %v", err, zonefile.ErrOutside)
	}
}

func TestRefusesOtherClass(t *testing.T) {
	t.Parallel()

	_, err := zonefile.Parse([]byte("www CH TXT \"x\"\n"), "example.com.zone", "example.com.")
	if !errors.Is(err, zonefile.ErrClass) {
		t.Errorf("error = %v, want %v", err, zonefile.ErrClass)
	}
}

func TestRefusesLargeInput(t *testing.T) {
	t.Parallel()

	_, err := zonefile.Parse([]byte(strings.Repeat("a", zonefile.MaxBytes+1)), "example.com.zone", "example.com.")
	if !errors.Is(err, zonefile.ErrTooLarge) {
		t.Errorf("error = %v, want %v", err, zonefile.ErrTooLarge)
	}
}

func TestStopsAtTooManyRecords(t *testing.T) {
	t.Parallel()

	_, err := zonefile.Parse([]byte("$GENERATE 1-65000 h$ A 192.0.2.1\n$GENERATE 1-65000 g$ A 192.0.2.1\n"), "example.com.zone", "example.com.")
	if !errors.Is(err, zonefile.ErrTooLarge) {
		t.Errorf("error = %v, want %v", err, zonefile.ErrTooLarge)
	}
}

func TestReportsSyntaxErrors(t *testing.T) {
	t.Parallel()

	_, err := zonefile.Parse([]byte("www IN A not-an-address\n"), "example.com.zone", "example.com.")
	if err == nil || !strings.Contains(err.Error(), "zone file") {
		t.Errorf("error = %v, want a zone file error", err)
	}
}

func TestWarnsAboutMissingFinalDot(t *testing.T) {
	t.Parallel()

	zone := parse(t, "@ MX 10 mail.example.com\nwww CNAME www.example.com.example.com.\nok MX 10 mail.example.com.\n")

	if len(zone.Warnings) != 2 {
		t.Fatalf("warnings = %q, want two", zone.Warnings)
	}

	if !strings.Contains(zone.Warnings[0], "final dot") {
		t.Errorf("warning = %q", zone.Warnings[0])
	}
}

func TestWarnsAboutCNAMEWithOtherData(t *testing.T) {
	t.Parallel()

	zone := parse(t, "www CNAME other.example.net.\nwww TXT \"x\"\n")

	if len(zone.Warnings) != 1 || !strings.Contains(zone.Warnings[0], "CNAME") {
		t.Errorf("warnings = %q", zone.Warnings)
	}
}

func TestLeavesOutDNSSECAndGlue(t *testing.T) {
	t.Parallel()

	zone := parse(t, `
@ DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==
@ DS 12345 13 2 49FD46E6C4B45C55D4AC3E3C9A5D3C7F4E3BD1B8D34B3B7A3E3F4A5B6C7D8E9F
sub NS ns.sub
sub DS 12345 13 2 49FD46E6C4B45C55D4AC3E3C9A5D3C7F4E3BD1B8D34B3B7A3E3F4A5B6C7D8E9F
ns.sub A 192.0.2.9
x.sub TXT "below"
www A 192.0.2.1
`)

	if zone.DNSSEC != 2 || zone.Glue != 2 {
		t.Errorf("DNSSEC = %d, Glue = %d, want 2 and 2", zone.DNSSEC, zone.Glue)
	}

	if got := fmt.Sprint(names(zone)); strings.Contains(got, "ns.sub.example.com. A") || !strings.Contains(got, "sub.example.com. DS") {
		t.Errorf("records = %v", got)
	}

	if got := zone.Delegations(); len(got) != 1 || got[0] != "sub.example.com." {
		t.Errorf("Delegations = %q", got)
	}
}

func TestOrigin(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, file, explicit, text, want string
		fails                            bool
	}{
		{name: "file name", file: "dir/example.com.zone", want: "example.com."},
		{name: "db suffix", file: "example.org.db", want: "example.org."},
		{name: "directive", file: "zone.txt", text: "; c\n$ORIGIN Example.NET.\n", want: "example.net."},
		{name: "explicit wins", file: "example.com.zone", explicit: "other.test", text: "$ORIGIN a.b.\n", want: "other.test."},
		{name: "relative directive ignored", file: "example.com.zone", text: "$ORIGIN sub\n", want: "example.com."},
		{name: "standard input", file: "-", fails: true},
		{name: "no dot in name", file: "zone", fails: true},
		{name: "root", file: "x", explicit: ".", fails: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := zonefile.Origin([]byte(test.text), test.file, test.explicit)
			if test.fails != (err != nil) || got != test.want {
				t.Errorf("Origin = %q, %v; want %q, fails=%v", got, err, test.want, test.fails)
			}
		})
	}
}

func TestDropsDuplicates(t *testing.T) {
	t.Parallel()

	zone := parse(t, "www A 192.0.2.1\nWWW 60 A 192.0.2.1\n")
	if len(zone.Records) != 1 {
		t.Errorf("records = %q, want one", names(zone))
	}
}

func BenchmarkParse10000Records(b *testing.B) {
	var text strings.Builder

	for index := range 10000 {
		fmt.Fprintf(&text, "host%d A 192.0.2.%d\n", index, index%250+1)
	}

	data := []byte(text.String())

	b.ResetTimer()

	for range b.N {
		if _, err := zonefile.Parse(data, "example.com.zone", "example.com."); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"", "www A 192.0.2.1\n", "$ORIGIN a.example.com.\n@ MX 10 m\n", "$TTL 1h\n( ( (", "$GENERATE 1-5 h$ A 192.0.2.$\n",
		"$INCLUDE /etc/hosts\n", "a TXT \"unterminated\n", "@ TYPE65 \\# 4 C0000201\n", "\\\n", "@ HTTPS 1 . alpn=h2\n", "*.a A 192.0.2.1\nsub NS ns.sub\nglue.sub A 192.0.2.2\n",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		zone, err := zonefile.Parse(data, "example.com.zone", "example.com.")
		if err != nil {
			return
		}

		for _, record := range zone.Records {
			if !dns.IsSubDomain("example.com.", record.Name) {
				t.Fatalf("record %q is outside the zone", record.Name)
			}
		}
	})
}

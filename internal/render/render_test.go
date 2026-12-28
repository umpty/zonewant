package render_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/rdata"
	"github.com/umpty/zonewant/internal/render"
)

const zone = "example.com."

func TestSafeWritesOutWhatCouldHideOrMove(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ name, in, want string }{
		{"plain", "www.example.com", "www.example.com"},
		{"escape", "a\x1b[2Jb", `a\u{1b}[2Jb`},
		{"line break", "a\nb\rc", `a\u{a}b\u{d}c`},
		{"bell and null", "\x07\x00", `\u{7}\u{0}`},
		{"right to left override", "a\u202eb", `a\u{202e}b`},
		{"zero width", "a\u200bb", `a\u{200b}b`},
		{"line separator", "a\u2028b", `a\u{2028}b`},
		{"bad utf-8", "a\xffb", `a\xffb`},
		{"unicode text", "r\u00e9sum\u00e9", "r\u00e9sum\u00e9"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := render.Safe(test.in); got != test.want {
				t.Errorf("Safe(%q) = %q, want %q", test.in, got, test.want)
			}
		})
	}
}

func txt(text string) check.Shown {
	return check.Shown{Type: dns.TypeTXT, Value: rdata.Value{Key: "TXT " + text, Text: `"` + text + `"`}}
}

func TestLongTXTValuesAreCutWithAnID(t *testing.T) {
	t.Parallel()

	options := render.Options{}

	for _, test := range []struct{ name, value, want string }{
		{"token after a name", "google-site-verification=SECRETTOKEN1234567890", `"google-site-verification=..."`},
		{"no equals sign", "SECRETTOKEN1234567890ABCDEF", `"SECRETTOKEN12345..."`},
		{"short equals sign", "v=other include:SECRETHOST.example.com ~all", `"v=other include:..."`},
		{"short value", "v=DMARC1", `"v=DMARC1"`},
	} {
		got := render.Value(txt(test.value), options)
		if !strings.HasPrefix(got, test.want) {
			t.Errorf("%s: Value = %q, want it to start with %q", test.name, got, test.want)
		}

		if strings.Contains(got, "SECRET") && !strings.Contains(test.want, "SECRET") {
			t.Errorf("%s: %q holds the value", test.name, got)
		}
	}

	one, other := render.Value(txt("same-start-here-1"), options), render.Value(txt("same-start-here-2"), options)
	if one == other {
		t.Errorf("two values that start alike look the same: %q", one)
	}
}

func TestShowTXTGivesTheWholeValue(t *testing.T) {
	t.Parallel()

	got := render.Value(txt("google-site-verification=SECRETTOKEN1234567890"), render.Options{ShowTXT: true})
	if got != `"google-site-verification=SECRETTOKEN1234567890"` {
		t.Errorf("Value = %q", got)
	}
}

func TestOtherTypesAreNotCut(t *testing.T) {
	t.Parallel()

	shown := check.Shown{Type: dns.TypeCNAME, Value: rdata.Value{Text: "a-very-long-internal-name.corp.example.com."}}
	if got := render.Value(shown, render.Options{}); got != shown.Value.Text {
		t.Errorf("Value = %q", got)
	}
}

func TestNames(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		zone:                       "@",
		"www.example.com.":         "www",
		"a.b.example.com.":         "a.b",
		"other.org.":               "other.org.",
		"x\x1b.example.com.":       `x\u{1b}`,
		"example.com.example.org.": "example.com.example.org.",
	} {
		if got := render.Name(in, zone); got != want {
			t.Errorf("Name(%q) = %q, want %q", in, got, want)
		}
	}

	if got := render.TypeName(65280); got != "TYPE65280" {
		t.Errorf("TypeName = %q", got)
	}
}

func result(findings ...check.Finding) *check.Result {
	return &check.Result{
		Origin: zone, Fleet: &check.Fleet{Origin: zone}, Findings: findings,
		Wanted: 3, AsWanted: 1, Differing: 1, Unknown: 1, Verdict: check.Different,
		Gaps: []string{"ns9: no answer within 2s"}, Notes: []string{"the serial differs"}, Warnings: []string{"w\x1b[31m"},
	}
}

func TestTextNeverPrintsControlCharacters(t *testing.T) {
	t.Parallel()

	finding := check.Finding{
		Kind: check.Missing, Name: "ev\x1b[2Jil.example.com.", Type: dns.TypeA, Servers: []string{"ns\x07"}, Detail: "d\u202e",
		Missing: []check.Shown{{Type: dns.TypeA, Value: rdata.Value{Text: "192.0.2.1\x1b"}}},
	}

	var out bytes.Buffer
	if err := render.Text(&out, result(finding), render.Options{}); err != nil {
		t.Fatal(err)
	}

	for _, char := range out.String() {
		if char != '\n' && (char < ' ' || char == 0x7f || char == '\u202e') {
			t.Fatalf("output has %q:\n%q", char, out.String())
		}
	}

	for _, want := range []string{"not checked: ns9", "note: the serial", "warning:", "1 of 3 records as they should be, 1 differ, 1 not checked. 0 name servers answered.", render.Safe("Records that are not in the file can only be found by name.")} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestQuietKeepsWhatWasNotChecked(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := render.Text(&out, result(), render.Options{Quiet: true}); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "not checked: ns9") || !strings.Contains(out.String(), "can only be found by name") ||
		strings.Contains(out.String(), "records as they should be") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestJSONHasTheDocumentedFields(t *testing.T) {
	t.Parallel()

	finding := check.Finding{
		Kind: check.Extra, Name: zone, Type: dns.TypeTXT, Servers: []string{"ns1"}, All: true,
		Extra: []check.Shown{txt("google-site-verification=SECRETTOKEN1234567890")},
	}

	var out bytes.Buffer
	if err := render.JSON(&out, result(finding), render.Options{}); err != nil {
		t.Fatal(err)
	}

	var document map[string]any
	if err := json.Unmarshal(out.Bytes(), &document); err != nil {
		t.Fatalf("not JSON: %v", err)
	}

	for _, field := range []string{"zone", "result", "intercepted", "servers", "findings", "records", "not_checked", "warnings", "notes", "not_compared", "extra_records", "name_servers_looked_up"} {
		if _, ok := document[field]; !ok {
			t.Errorf("field %q is missing", field)
		}
	}

	if strings.Contains(out.String(), "SECRETTOKEN") {
		t.Errorf("TXT value in the JSON:\n%s", out.String())
	}

	if document["result"] != "different" {
		t.Errorf("result = %v", document["result"])
	}
}

func TestInterceptionHidesFindings(t *testing.T) {
	t.Parallel()

	made := result(check.Finding{Kind: check.Missing, Name: "www.example.com.", Type: dns.TypeA})
	made.Fleet.Intercepted, made.Fleet.InterceptedBy = true, "the network answers for them"
	made.Verdict = check.NotChecked

	var text, document bytes.Buffer

	if err := render.Text(&text, made, render.Options{}); err != nil {
		t.Fatal(err)
	}

	if err := render.JSON(&document, made, render.Options{}); err != nil {
		t.Fatal(err)
	}

	if !strings.HasPrefix(text.String(), "No verdict: the network answers for them.") || strings.Contains(text.String(), "missing") ||
		!strings.Contains(text.String(), "Records that are not in the file can only be found by name.") {
		t.Errorf("text:\n%s", text.String())
	}

	if strings.Contains(document.String(), `"www"`) || strings.Contains(document.String(), "missing") || !strings.Contains(document.String(), `"not_checked"`) {
		t.Errorf("json:\n%s", document.String())
	}
}

func TestJSONNeverHoldsControlCharacters(t *testing.T) {
	t.Parallel()

	finding := check.Finding{
		Kind: check.Missing, Name: "ev\x1b[2Jil.example.com.", Type: dns.TypeA, Servers: []string{"ns\x07"}, Detail: "d\u202e",
		Missing: []check.Shown{{Type: dns.TypeA, Value: rdata.Value{Text: "192.0.2.1\x1b"}}},
	}

	made := result(finding)
	made.Fleet.Servers = []*check.Server{{Label: "bad\x1b", Reason: "r\x00", Status: check.NoAnswer}}

	var out bytes.Buffer
	if err := render.JSON(&out, made, render.Options{}); err != nil {
		t.Fatal(err)
	}

	if strings.ContainsAny(out.String(), "\x1b\x07\x00\u202e") {
		t.Errorf("control characters in the JSON:\n%q", out.String())
	}

	if !strings.Contains(out.String(), `u{1b}`) {
		t.Errorf("the escape was not written out:\n%s", out.String())
	}
}

func FuzzSafe(f *testing.F) {
	for _, seed := range []string{"", "a\x1b[2Jb", "a\u202eb", "\xff\xfe", "\u200b", "plain"} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, text string) {
		got := render.Safe(text)
		if !utf8.ValidString(got) {
			t.Fatalf("Safe(%q) = %q is not UTF-8", text, got)
		}

		for _, char := range got {
			if unicode.IsControl(char) || unicode.Is(unicode.Cf, char) || unicode.Is(unicode.Zl, char) || unicode.Is(unicode.Zp, char) {
				t.Fatalf("Safe(%q) = %q holds %U", text, got, char)
			}
		}
	})
}

func TestDelegationFindingNamesTheServerFirst(t *testing.T) {
	t.Parallel()

	finding := check.Finding{
		Kind: check.Delegation, Name: zone, Type: dns.TypeNS, Servers: []string{"ns2"},
		Extra:  []check.Shown{{Type: dns.TypeNS, Value: rdata.Value{Text: "ns1.example.com"}}},
		Detail: "the parent zone com names ns1.example.com, ns2.example.com",
	}

	var out bytes.Buffer
	if err := render.Text(&out, result(finding), render.Options{Quiet: true}); err != nil {
		t.Fatal(err)
	}

	want := "@  NS  ns2 names ns1.example.com, but the parent zone com names ns1.example.com, ns2.example.com\n"
	if !strings.Contains(out.String(), want) {
		t.Errorf("output:\n%s\nwant a line %q", out.String(), want)
	}
}

func TestPolicyTXTValuesAreShownWhole(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"v=spf1 include:_spf.example.net include:other.example.org ~all", "V=DMARC1; p=reject; rua=mailto:d@example.com;"} {
		if got := render.Value(txt(value), render.Options{}); got != `"`+value+`"` {
			t.Errorf("Value = %q", got)
		}
	}
}

func TestLinesOfAnErrorAreKeptApart(t *testing.T) {
	t.Parallel()

	if got := render.SafeLines("first\nsecond \x1b[0m\n"); got != "first\nsecond \\u{1b}[0m" {
		t.Errorf("SafeLines = %q", got)
	}
}

func TestSummarySaysWhatWasFineOnTheServersReached(t *testing.T) {
	t.Parallel()

	made := result()
	made.Wanted, made.AsWanted, made.OnReached, made.Differing, made.Unknown = 6, 0, 6, 0, 6

	var out bytes.Buffer
	if err := render.Text(&out, made, render.Options{}); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "6 of 6 records as they should be on the name servers that answered") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestNotAskedIsSaidInTextAndJSON(t *testing.T) {
	t.Parallel()

	made := result()
	made.NotAsked = []string{"names that are not in the file"}

	var text, document bytes.Buffer

	if err := render.Text(&text, made, render.Options{Quiet: true}); err != nil {
		t.Fatal(err)
	}

	if err := render.JSON(&document, made, render.Options{}); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(text.String(), "Not asked: names that are not in the file") || !strings.Contains(document.String(), `"not_asked"`) ||
		!strings.Contains(document.String(), `"parent_seen"`) {
		t.Errorf("text:\n%s\njson:\n%s", text.String(), document.String())
	}
}

package check_test

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"pgregory.net/rapid"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/discover"
	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnstest"
	"github.com/umpty/zonewant/internal/rules"
	"github.com/umpty/zonewant/internal/zonefile"
)

const origin = "example.test."

const header = `
@ SOA ns1 host 1 3600 600 86400 300
@ NS ns1
@ NS ns2
ns1 A 127.0.0.1
ns2 A 127.0.0.1
`

const body = `
@ MX 10 mail
@ TXT "v=spf1 include:a.example.test ~all"
www A 192.0.2.10
www A 192.0.2.11
mail A 192.0.2.20
mail AAAA 2001:db8::20
`

const wantText = header + body

func zone(t *testing.T, text string) *zonefile.Zone {
	t.Helper()

	parsed, err := zonefile.Parse([]byte(text), "example.test.zone", origin)
	if err != nil {
		t.Fatalf("zone: %v", err)
	}

	return parsed
}

func run(t *testing.T, want string, behaviors []dnstest.Behavior, texts []string, ignore ...string) *check.Result {
	t.Helper()

	addrs := make([]netip.AddrPort, 0, len(texts))

	for index, text := range texts {
		addrs = append(addrs, dnstest.Start(t, origin, text, behaviors[index]).Addr)
	}

	set := rules.New(origin)
	for _, line := range ignore {
		if err := set.Add(line); err != nil {
			t.Fatal(err)
		}
	}

	timeout := 10 * time.Second
	if slices.Contains(behaviors, dnstest.Drop) {
		timeout = time.Second
	}

	result, err := check.Run(t.Context(), &check.Config{
		Client: &dnsio.Client{Timeout: timeout, Tries: 1}, Servers: addrs,
		Zone:  zone(t, want),
		Rules: set,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	return result
}

func same(count int, text string) (behaviors []dnstest.Behavior, texts []string) {
	behaviors = make([]dnstest.Behavior, count)
	texts = make([]string, count)

	for index := range texts {
		texts[index] = text
	}

	return behaviors, texts
}

func TestEqualWhenEveryServerHasEverything(t *testing.T) {
	t.Parallel()

	behaviors, texts := same(3, wantText)
	result := run(t, wantText, behaviors, texts)

	if result.Verdict != check.Equal || len(result.Findings) != 0 {
		t.Fatalf("verdict = %s, findings = %+v, gaps = %v", result.Verdict, result.Findings, result.Gaps)
	}

	if result.Wanted != 10 || result.AsWanted != 10 || result.Differing != 0 || result.Unknown != 0 {
		t.Errorf("counts = %d, %d, %d, %d", result.Wanted, result.AsWanted, result.Differing, result.Unknown)
	}
}

func TestNoFalseAlarmFromSpellingAndOrder(t *testing.T) {
	t.Parallel()

	live := header + `
@ TXT "v=spf1 include:a.example.test" " ~all"
@ MX 10 MAIL.example.test.
www A 192.0.2.11
www A 192.0.2.10
MAIL A 192.0.2.20
mail AAAA 2001:0DB8:0:0:0:0:0:20
`
	behaviors, texts := same(2, live)
	result := run(t, wantText, behaviors, texts)

	if result.Verdict != check.Equal {
		t.Errorf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
	}
}

func TestFindsTheServerThatLacksARecord(t *testing.T) {
	t.Parallel()

	stale := strings.Replace(wantText, "www A 192.0.2.11\n", "", 1)
	behaviors := []dnstest.Behavior{dnstest.Normal, dnstest.Normal, dnstest.Normal}
	result := run(t, wantText, behaviors, []string{wantText, stale, wantText})

	if result.Verdict != check.Different || len(result.Findings) != 1 {
		t.Fatalf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
	}

	finding := result.Findings[0]
	if finding.Kind != check.Missing || finding.Name != "www.example.test." || len(finding.Servers) != 1 || finding.All {
		t.Errorf("finding = %+v", finding)
	}

	if result.Differing != 1 || result.AsWanted != 9 {
		t.Errorf("Differing = %d, AsWanted = %d", result.Differing, result.AsWanted)
	}
}

func TestFindsOtherDataAndExtraData(t *testing.T) {
	t.Parallel()

	live := strings.Replace(wantText, "@ MX 10 mail", "@ MX 10 old.mail.test.", 1) + `@ TXT "google-site-verification=abc"` + "\n"
	behaviors, texts := same(2, live)
	result := run(t, wantText, behaviors, texts)

	kinds := make(map[check.Kind]bool)
	for _, finding := range result.Findings {
		kinds[finding.Kind] = true

		if !finding.All {
			t.Errorf("finding is not on all servers: %+v", finding)
		}
	}

	if !kinds[check.Replaced] || !kinds[check.Extra] || len(result.Findings) != 2 {
		t.Errorf("findings = %+v", result.Findings)
	}
}

func TestFindsExtraTypeAtKnownName(t *testing.T) {
	t.Parallel()

	live := wantText + "www TXT \"surprise\"\n"
	behaviors, texts := same(1, live)

	result := run(t, wantText, behaviors, texts)
	if len(result.Findings) != 1 || result.Findings[0].Kind != check.Extra || result.Findings[0].Type != dns.TypeTXT {
		t.Errorf("findings = %+v", result.Findings)
	}
}

func TestDoesNotLookForUnknownNames(t *testing.T) {
	t.Parallel()

	live := wantText + "hidden A 192.0.2.99\n"
	behaviors, texts := same(1, live)

	if result := run(t, wantText, behaviors, texts); result.Verdict != check.Equal {
		t.Errorf("verdict = %s", result.Verdict)
	}
}

func TestSilentServerIsNeverEqual(t *testing.T) {
	t.Parallel()

	behaviors := []dnstest.Behavior{dnstest.Normal, dnstest.Drop}
	result := run(t, wantText, behaviors, []string{wantText, wantText})

	if result.Verdict != check.NotChecked || !strings.Contains(strings.Join(result.Gaps, "\n"), "no answer within") {
		t.Errorf("verdict = %s, gaps = %v", result.Verdict, result.Gaps)
	}

	if result.Unknown != result.Wanted {
		t.Errorf("Unknown = %d of %d", result.Unknown, result.Wanted)
	}
}

func TestDifferenceIsReportedEvenWhenAServerIsSilent(t *testing.T) {
	t.Parallel()

	stale := strings.Replace(wantText, "www A 192.0.2.11\n", "", 1)
	behaviors := []dnstest.Behavior{dnstest.Normal, dnstest.Drop}
	result := run(t, wantText, behaviors, []string{stale, wantText})

	if result.Verdict != check.Different || len(result.Gaps) == 0 {
		t.Errorf("verdict = %s, gaps = %v", result.Verdict, result.Gaps)
	}
}

func TestRefusingServerIsLame(t *testing.T) {
	t.Parallel()

	behaviors := []dnstest.Behavior{dnstest.Normal, dnstest.Refuse}
	result := run(t, wantText, behaviors, []string{wantText, wantText})

	if result.Verdict != check.Different || len(result.Findings) != 1 || result.Findings[0].Kind != check.NotServing {
		t.Errorf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
	}
}

func TestNothingIsAsWantedWhenNoServerServesTheZone(t *testing.T) {
	t.Parallel()

	result := run(t, wantText, []dnstest.Behavior{dnstest.Refuse}, []string{wantText})

	if result.AsWanted != 0 || result.Unknown != result.Wanted || result.Wanted == 0 {
		t.Errorf("AsWanted = %d, Unknown = %d, Wanted = %d", result.AsWanted, result.Unknown, result.Wanted)
	}
}

func TestBrokenServerIsNotChecked(t *testing.T) {
	t.Parallel()

	behaviors := []dnstest.Behavior{dnstest.Normal, dnstest.Fail}
	result := run(t, wantText, behaviors, []string{wantText, wantText})

	if result.Verdict != check.NotChecked || len(result.Gaps) != 1 || !strings.Contains(result.Gaps[0], "SERVFAIL") {
		t.Errorf("verdict = %s, gaps = %v", result.Verdict, result.Gaps)
	}
}

func TestACacheIsNotAnAuthority(t *testing.T) {
	t.Parallel()

	behaviors, texts := same(2, wantText)
	behaviors[1] = dnstest.Cache
	result := run(t, wantText, behaviors, texts)

	if result.Verdict != check.NotChecked || result.Fleet.Intercepted || len(result.Gaps) != 1 {
		t.Errorf("verdict = %s, intercepted = %v, gaps = %v", result.Verdict, result.Fleet.Intercepted, result.Gaps)
	}
}

func TestAResolverThatCopiesTheAuthorityBitIsNotTrusted(t *testing.T) {
	t.Parallel()

	stale := strings.Replace(wantText, "www A 192.0.2.11\n", "", 1)
	result := run(t, wantText, []dnstest.Behavior{dnstest.Resolver}, []string{stale})

	if result.Verdict != check.NotChecked || len(result.Findings) != 0 || !result.Fleet.Intercepted {
		t.Errorf("verdict = %s, findings = %+v, gaps = %v", result.Verdict, result.Findings, result.Gaps)
	}
}

func TestOnlyCachesMeansInterception(t *testing.T) {
	t.Parallel()

	behaviors := []dnstest.Behavior{dnstest.Cache, dnstest.Cache}
	stale := strings.Replace(wantText, "www A 192.0.2.11\n", "", 1)
	result := run(t, wantText, behaviors, []string{stale, stale})

	if result.Verdict != check.NotChecked || !result.Fleet.Intercepted || len(result.Findings) != 0 {
		t.Errorf("verdict = %s, intercepted = %v, findings = %+v", result.Verdict, result.Fleet.Intercepted, result.Findings)
	}
}

func TestFollowsTruncatedAnswersOverTCP(t *testing.T) {
	t.Parallel()

	behaviors := []dnstest.Behavior{dnstest.TruncateUDP}
	result := run(t, wantText, behaviors, []string{wantText})

	if result.Verdict != check.Equal {
		t.Errorf("verdict = %s, gaps = %v, findings = %+v", result.Verdict, result.Gaps, result.Findings)
	}
}

func TestNameThatDoesNotExistIsSaid(t *testing.T) {
	t.Parallel()

	live := strings.Replace(wantText, "mail A 192.0.2.20\nmail AAAA 2001:db8::20\n", "", 1)
	behaviors, texts := same(1, live)
	result := run(t, wantText, behaviors, texts)

	found := false

	for _, finding := range result.Findings {
		if finding.Name == "mail.example.test." && finding.Detail == "the name does not exist" {
			found = true
		}
	}

	if !found {
		t.Errorf("findings = %+v", result.Findings)
	}
}

func TestIgnoreRules(t *testing.T) {
	t.Parallel()

	live := strings.Replace(wantText, "www A 192.0.2.11\n", "", 1) + "_acme-challenge TXT \"x\"\n"
	want := wantText + "_acme-challenge TXT \"y\"\n"
	behaviors, texts := same(1, live)

	if result := run(t, want, behaviors, texts); result.Verdict != check.Different || len(result.Findings) != 2 {
		t.Fatalf("without rules: %+v", result.Findings)
	}

	result := run(t, want, behaviors, texts, "_acme-challenge", "www A")
	if result.Verdict != check.Equal || result.Skipped.Ignored != 3 {
		t.Errorf("verdict = %s, findings = %+v, ignored = %d", result.Verdict, result.Findings, result.Skipped.Ignored)
	}
}

func TestIgnoredTypeIsNotAskedAndNotFlaggedAsExtra(t *testing.T) {
	t.Parallel()

	live := wantText + "www TXT \"managed elsewhere\"\n"
	behaviors, texts := same(1, live)

	if result := run(t, wantText, behaviors, texts, "www TXT"); result.Verdict != check.Equal {
		t.Errorf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
	}
}

func TestAnyRule(t *testing.T) {
	t.Parallel()

	live := strings.Replace(wantText, "www A 192.0.2.10\nwww A 192.0.2.11\n", "www A 198.51.100.1\n", 1)
	behaviors, texts := same(1, live)

	if result := run(t, wantText, behaviors, texts, "any www A"); result.Verdict != check.Equal {
		t.Errorf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
	}

	gone := strings.Replace(wantText, "www A 192.0.2.10\nwww A 192.0.2.11\n", "", 1)
	behaviors, texts = same(1, gone)

	if result := run(t, wantText, behaviors, texts, "any www A"); result.Verdict != check.Different {
		t.Errorf("verdict = %s, want different when no A exists", result.Verdict)
	}
}

func TestDifferentSerialsAreANoteOnly(t *testing.T) {
	t.Parallel()

	newer := strings.Replace(wantText, "ns1 host 1 ", "ns1 host 2 ", 1)
	behaviors := []dnstest.Behavior{dnstest.Normal, dnstest.Normal}
	result := run(t, wantText, behaviors, []string{wantText, newer})

	if result.Verdict != check.Equal || len(result.Notes) != 1 || !strings.Contains(result.Notes[0], "serial") {
		t.Errorf("verdict = %s, notes = %v", result.Verdict, result.Notes)
	}
}

func TestWildcardAnswersAreNotTakenForTheName(t *testing.T) {
	t.Parallel()

	live := strings.Replace(wantText, "www A 192.0.2.10\nwww A 192.0.2.11\n", "* A 198.51.100.7\n", 1)
	behaviors, texts := same(1, live)
	result := run(t, wantText, behaviors, texts)

	var detail string

	for _, finding := range result.Findings {
		if finding.Name == "www.example.test." {
			detail = finding.Detail
		}
	}

	if !strings.Contains(detail, "*.example.test") {
		t.Errorf("findings = %+v", result.Findings)
	}
}

func TestOrderOfRecordsNeverMakesADifference(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(draw *rapid.T) {
		last := rapid.SliceOfNDistinct(rapid.IntRange(1, 250), 1, 12, rapid.ID[int]).Draw(draw, "hosts")

		var want, live strings.Builder

		want.WriteString(header)
		live.WriteString(header)

		for _, host := range last {
			fmt.Fprintf(&want, "www A 192.0.2.%d\n", host)
		}

		for _, host := range rapid.Permutation(last).Draw(draw, "order") {
			fmt.Fprintf(&live, "www A 192.0.2.%d\n", host)
		}

		behaviors, texts := same(2, live.String())

		var result *check.Result

		t.Run("servers", func(sub *testing.T) { result = run(sub, want.String(), behaviors, texts) })

		if result.Verdict != check.Equal {
			draw.Fatalf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
		}
	})
}

const parentOnly = `
@ SOA ns1 host 1 3600 600 86400 300
example NS ns9.elsewhere.test.
ns1 A 127.0.0.1
@ NS ns1
`

func TestServerThatOnlyRefersIsLame(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "test.", parentOnly, dnstest.Normal)

	result, err := check.Run(t.Context(), &check.Config{
		Client: &dnsio.Client{Timeout: 5 * time.Second, Tries: 1}, Servers: []netip.AddrPort{server.Addr},
		Zone: zone(t, wantText), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	if result.Verdict != check.Different || len(result.Findings) != 1 || result.Findings[0].Kind != check.NotServing ||
		!strings.Contains(result.Findings[0].Detail, "refers to other name servers") {
		t.Errorf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
	}
}

func TestAskedQuestionsAreFewAndOnlyAboutKnownNames(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText+"hidden A 192.0.2.99\n", dnstest.Normal)

	_, err := check.Run(t.Context(), &check.Config{
		Client: &dnsio.Client{Timeout: 5 * time.Second, Tries: 1}, Servers: []netip.AddrPort{server.Addr},
		Zone: zone(t, wantText), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	asked := server.Asked()
	for _, question := range asked {
		if strings.HasPrefix(question, "hidden.") {
			t.Errorf("asked about a name that is not in the file: %s", question)
		}
	}

	if len(asked) > 100 || !slices.Contains(asked, "www.example.test. AAAA") || !slices.Contains(asked, "example.test. NS") {
		t.Errorf("asked %d questions: %v", len(asked), asked)
	}
}

func TestOneSlowServerStopsBeingAsked(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText, dnstest.Normal)
	silent := dnstest.Start(t, origin, wantText, dnstest.Drop)

	result, err := check.Run(t.Context(), &check.Config{
		Client:  &dnsio.Client{Timeout: 200 * time.Millisecond, Tries: 1},
		Servers: []netip.AddrPort{server.Addr, silent.Addr},
		Zone:    zone(t, wantText), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	if result.Verdict != check.NotChecked || silent.Questions() > 4 {
		t.Errorf("verdict = %s, the silent server was asked %d questions", result.Verdict, silent.Questions())
	}
}

func TestServerThatStopsAnsweringIsLeftAlone(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText, dnstest.Normal)
	quitting := dnstest.Start(t, origin, wantText, dnstest.DropLater)

	result, err := check.Run(t.Context(), &check.Config{
		Client:  &dnsio.Client{Timeout: 200 * time.Millisecond, Tries: 1},
		Servers: []netip.AddrPort{server.Addr, quitting.Addr},
		Zone:    zone(t, wantText), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	if result.Verdict != check.NotChecked || quitting.Questions() > 20 || !strings.Contains(strings.Join(result.Gaps, "\n"), "questions got no usable reply") {
		t.Errorf("verdict = %s, asked %d questions, gaps = %v", result.Verdict, quitting.Questions(), result.Gaps)
	}
}

func TestRateLimitSpacesTheQuestions(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText, dnstest.Normal)
	started := time.Now()

	result, err := check.Run(t.Context(), &check.Config{
		Client:  &dnsio.Client{Timeout: 5 * time.Second, Tries: 1},
		Servers: []netip.AddrPort{server.Addr},
		Rate:    200,
		Zone:    zone(t, wantText), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	minimum := time.Duration(server.Questions()-1) * time.Second / 200
	if elapsed := time.Since(started); elapsed < minimum || result.Verdict != check.Equal {
		t.Errorf("%d questions in %v, want at least %v; verdict = %s", server.Questions(), elapsed, minimum, result.Verdict)
	}
}

func TestLoopbackServersNeverMeetTheCanary(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText, dnstest.Normal)
	interceptor := dnstest.Start(t, origin, wantText, dnstest.Cache)

	result, err := check.Run(t.Context(), &check.Config{
		Client: &dnsio.Client{Timeout: 5 * time.Second, Tries: 1, Route: func(to netip.AddrPort) netip.AddrPort {
			if to == check.CanaryAddress() {
				return interceptor.Addr
			}

			return to
		}},
		Servers: []netip.AddrPort{server.Addr},
		Canary:  check.CanaryAddress(),
		Zone:    zone(t, wantText), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	if result.Fleet.Intercepted || interceptor.Questions() != 0 || result.Verdict != check.Equal {
		t.Errorf("intercepted = %v, the canary was asked %d times, verdict = %s", result.Fleet.Intercepted, interceptor.Questions(), result.Verdict)
	}
}

func TestProgressIsReportedWhileQuestionsAreAsked(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText, dnstest.Normal)

	var (
		mutex sync.Mutex
		seen  [][2]int
	)

	_, err := check.Run(t.Context(), &check.Config{
		Client:  &dnsio.Client{Timeout: 5 * time.Second, Tries: 1},
		Servers: []netip.AddrPort{server.Addr},
		Rate:    20,
		Progress: func(done, total int) {
			mutex.Lock()
			defer mutex.Unlock()

			seen = append(seen, [2]int{done, total})
		},
		Zone: zone(t, wantText), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	mutex.Lock()
	defer mutex.Unlock()

	if len(seen) == 0 || seen[0][1] < 20 || seen[len(seen)-1][0] <= seen[0][0] && len(seen) > 1 {
		t.Errorf("progress = %v", seen)
	}
}

func TestACutReplyIsNeverTakenForAMissingRecord(t *testing.T) {
	t.Parallel()

	result := run(t, wantText, []dnstest.Behavior{dnstest.CutWithoutTCP}, []string{wantText})

	if result.Verdict != check.NotChecked || len(result.Findings) != 0 {
		t.Errorf("verdict = %s, findings = %+v, gaps = %v", result.Verdict, result.Findings, result.Gaps)
	}
}

func typeName(kind uint16) string { return dns.TypeToString[kind] }

func newResolver(client *dnsio.Client) *discover.Resolver {
	return &discover.Resolver{Client: client, Roots: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")}}
}

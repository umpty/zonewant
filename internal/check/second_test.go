package check_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnstest"
	"github.com/umpty/zonewant/internal/rules"
)

func explicit(t *testing.T, want string, set *rules.Set, servers ...*dnstest.Server) *check.Result {
	t.Helper()

	addrs := make([]netip.AddrPort, len(servers))
	for index, server := range servers {
		addrs[index] = server.Addr
	}

	result, err := check.Run(t.Context(), &check.Config{
		Client:  &dnsio.Client{Timeout: 5 * time.Second, Tries: 1},
		Servers: addrs,
		Zone:    zone(t, want), Rules: set,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	return result
}

func TestAFailedLookupOfOneFamilyIsNeverEqual(t *testing.T) {
	t.Parallel()

	child := childZone("ns1.example.test.", "ns2.example.test.")
	setup := newChain(t, child, child)

	for _, server := range setup.servers {
		if server.Addr != setup.servers[rootAddr].Addr {
			server.Reject(dns.RcodeServerFailure, dns.TypeAAAA)
		}
	}

	result := setup.run(t, twoNames+"www A 192.0.2.10\nwww A 192.0.2.11\n")

	if result.Verdict == check.Equal || !strings.Contains(strings.Join(result.Gaps, "\n"), "AAAA") {
		t.Errorf("verdict = %s, gaps = %v", result.Verdict, result.Gaps)
	}
}

func TestWhatTheRulesLeftOutIsSaid(t *testing.T) {
	t.Parallel()

	live := wantText + "@ SRV 1 1 5060 sip.example.test.\nwww SSHFP 1 1 123456789ABCDEF67890123456789ABCDEF67890\n"
	set := rules.New(origin)

	for _, line := range []string{"@ SRV", "www SSHFP"} {
		if err := set.Add(line); err != nil {
			t.Fatal(err)
		}
	}

	result := explicit(t, wantText, set, dnstest.Start(t, origin, live, dnstest.Normal))
	said := strings.Join(result.NotAsked, "\n")

	if result.Verdict != check.Equal || !strings.Contains(said, "2 questions that the rules left out") || !strings.Contains(said, "SRV at @") || !strings.Contains(said, "SSHFP at www") {
		t.Errorf("verdict = %s, not asked: %v", result.Verdict, result.NotAsked)
	}
}

func TestOnlyTheTypesThatWereAskedAreNamed(t *testing.T) {
	t.Parallel()

	set := rules.New(origin)

	for _, line := range []string{"@ SRV", "ns1 SRV"} {
		if err := set.Add(line); err != nil {
			t.Fatal(err)
		}
	}

	result := explicit(t, "@ NS ns1.example.test.\nns1 A 127.0.0.1\n", set, dnstest.Start(t, origin, wantText, dnstest.Normal))

	var line string

	for _, each := range result.NotAsked {
		if strings.HasPrefix(each, "at a name of the file") {
			line = each
		}
	}

	if line == "" || strings.Contains(line, "SRV") || !strings.Contains(line, "CNAME") {
		t.Errorf("the line says %q", line)
	}
}

func TestAStarInAnyRuleLoosensAndAsksNothingOfItsOwn(t *testing.T) {
	t.Parallel()

	set := rules.New(origin)
	if err := set.Add("any * A"); err != nil {
		t.Fatal(err)
	}

	want := "@ NS ns1\nalias A 192.0.2.250\n"
	live := wantText + "alias A 192.0.2.9\n"

	result := explicit(t, want, set, dnstest.Start(t, origin, live, dnstest.Normal))

	for _, finding := range result.Findings {
		if strings.HasPrefix(finding.Name, "*") {
			t.Errorf("a record of the name * was wanted: %+v", finding)
		}
	}

	if result.Verdict != check.Equal && result.Verdict != check.Different {
		t.Errorf("verdict = %s", result.Verdict)
	}

	for _, finding := range result.Findings {
		if finding.Name == "alias.example.test." && finding.Type == dns.TypeA {
			t.Errorf("the rule did not loosen alias: %+v", finding)
		}
	}
}

func TestAServerThatRefusesUnusualTypesDoesNotDecide(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText, dnstest.Normal)
	server.Reject(dns.RcodeNotImplemented, dns.TypeLOC, dns.TypeURI, dns.TypeDNAME, dns.TypeNAPTR)

	result := explicit(t, wantText, rules.New(origin), server)

	notes := strings.Join(result.Notes, "\n")
	if result.Verdict != check.Equal || !strings.Contains(notes, "not answered by this server: LOC, NAPTR, DNAME, URI") {
		t.Errorf("verdict = %s, gaps = %v, notes = %v", result.Verdict, result.Gaps, result.Notes)
	}
}

func TestAServerThatRefusesATypeOfTheFileStaysNotChecked(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText+"www LOC 52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m\n", dnstest.Normal)
	server.Reject(dns.RcodeNotImplemented, dns.TypeLOC)

	result := explicit(t, wantText+"www LOC 52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m\n", rules.New(origin), server)

	if result.Verdict != check.NotChecked || !strings.Contains(strings.Join(result.Gaps, "\n"), "LOC") {
		t.Errorf("verdict = %s, gaps = %v", result.Verdict, result.Gaps)
	}
}

func TestABadReplyIsNotASilentServer(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText, dnstest.MismatchLater)

	result := explicit(t, wantText, rules.New(origin), server)

	if result.Verdict != check.NotChecked || server.Questions() < 40 {
		t.Errorf("verdict = %s, the server got %d questions: it was given up on after the bad replies", result.Verdict, server.Questions())
	}
}

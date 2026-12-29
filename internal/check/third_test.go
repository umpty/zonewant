package check_test

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnstest"
	"github.com/umpty/zonewant/internal/rules"
)

const (
	plainFile = header + "www A 192.0.2.10\nwww A 192.0.2.11\n"
	leftOver  = plainFile + "www AAAA 2001:db8::bad\n"
)

func gapsOf(result *check.Result) string { return strings.Join(result.Gaps, "\n") }

func TestOneShortFailureOfARecordTypeDoesNotHideALeftOver(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, leftOver, dnstest.Normal)
	server.FailOnce("www.example.test.", dns.TypeAAAA, dns.RcodeServerFailure)

	result := explicit(t, plainFile, rules.New(origin), server)
	if result.Verdict != check.NotChecked || !strings.Contains(gapsOf(result), "AAAA") {
		t.Errorf("verdict = %s, gaps = %v", result.Verdict, result.Gaps)
	}
}

func TestSilenceOnOneNameIsNotTheSameAsNeverAnswering(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, plainFile+"@ SRV 1 1 5060 sip.example.test.\n", dnstest.Normal)
	server.FailOnce("www.example.test.", dns.TypeSRV, dns.RcodeServerFailure)

	result := explicit(t, plainFile, rules.New(origin), server)
	if result.Verdict == check.Equal || !strings.Contains(gapsOf(result), "SRV") {
		t.Errorf("verdict = %s, gaps = %v, findings = %+v", result.Verdict, result.Gaps, result.Findings)
	}
}

func TestOneOfTwoServersRefusingAnUnusualTypeIsNotEnough(t *testing.T) {
	t.Parallel()

	clean := dnstest.Start(t, origin, plainFile+"www SRV 1 1 5060 sip.example.test.\n", dnstest.Normal)
	refusing := dnstest.Start(t, origin, plainFile, dnstest.Normal)
	refusing.Reject(dns.RcodeNotImplemented, dns.TypeSRV)

	result := explicit(t, plainFile, rules.New(origin), clean, refusing)
	if result.Verdict != check.Different || !strings.Contains(gapsOf(result), "SRV") {
		t.Errorf("verdict = %s, gaps = %v, findings = %+v", result.Verdict, result.Gaps, result.Findings)
	}
}

func TestAServerThatNeverAnswersForAUsualTypeIsNotChecked(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, leftOver, dnstest.Normal)
	server.Reject(dns.RcodeServerFailure, dns.TypeAAAA)

	result := explicit(t, plainFile, rules.New(origin), server)
	if result.Verdict != check.NotChecked {
		t.Errorf("verdict = %s, notes = %v", result.Verdict, result.Notes)
	}
}

func TestAFailedDSAtADelegationIsNotChecked(t *testing.T) {
	t.Parallel()

	live := plainFile + "sub NS ns.other.test.\n"
	server := dnstest.Start(t, origin, live, dnstest.Normal)
	server.Reject(dns.RcodeServerFailure, dns.TypeDS)

	result := explicit(t, live, rules.New(origin), server)
	if result.Verdict != check.NotChecked || !strings.Contains(gapsOf(result), "DS") {
		t.Errorf("verdict = %s, gaps = %v", result.Verdict, result.Gaps)
	}
}

func names(count int) string {
	var text strings.Builder

	for index := range count {
		fmt.Fprintf(&text, "host%d A 192.0.2.%d\n", index, index%250+1)
	}

	return text.String()
}

func TestASilentTypeIsGivenUpAfterAFewNames(t *testing.T) {
	t.Parallel()

	for _, count := range []int{21, 200} {
		text := header + names(count)
		server := dnstest.Start(t, origin, text, dnstest.Normal)
		server.Reject(dnstest.Silent, dns.TypeLOC, dns.TypeURI)

		started := time.Now()

		result, err := check.Run(t.Context(), &check.Config{
			Client:  &dnsio.Client{Timeout: 500 * time.Millisecond, Tries: 1},
			Servers: []netip.AddrPort{server.Addr},
			Zone:    zone(t, text), Rules: rules.New(origin),
		})
		if err != nil {
			t.Fatal(err)
		}

		bound := 2 * (check.GiveUpAfter() + 4) * 2 // two types, the first names and the open questions, UDP and TCP
		silent := 0

		for _, question := range server.Asked() {
			if strings.HasSuffix(question, " LOC") || strings.HasSuffix(question, " URI") {
				silent++
			}
		}

		if result.Verdict != check.Equal || silent > bound || time.Since(started) > 60*time.Second {
			t.Errorf("%d names: verdict = %s, %d questions of the silent types in %v, gaps = %v", count, result.Verdict, silent, time.Since(started), result.Gaps)
		}

		if !strings.Contains(strings.Join(result.Notes, "\n"), "not asked at the other names") {
			t.Errorf("%d names: the give up is not said: %v", count, result.Notes)
		}
	}
}

func TestTheTimeOfTheFirstRepliesIsKept(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, wantText, dnstest.Normal)
	server.Delay(150 * time.Millisecond)

	var (
		mutex   sync.Mutex
		slowest time.Duration
	)

	_, err := check.Run(t.Context(), &check.Config{
		Client:  &dnsio.Client{Timeout: 5 * time.Second, Tries: 1},
		Servers: []netip.AddrPort{server.Addr},
		Announce: func(_, _, _ int, took time.Duration) {
			mutex.Lock()
			defer mutex.Unlock()

			slowest = took
		},
		Zone: zone(t, wantText), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	mutex.Lock()
	defer mutex.Unlock()

	if slowest < 150*time.Millisecond {
		t.Errorf("the announcement got %v for replies that take 150 ms", slowest)
	}
}

func TestAnAnswerWithoutAuthorityForAnUnusualTypeIsNotLeftOut(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, plainFile, dnstest.Normal)
	server.Reject(dnstest.NoAuthority, dns.TypeSRV)

	result := explicit(t, plainFile, rules.New(origin), server)
	if result.Verdict != check.NotChecked || !strings.Contains(gapsOf(result), "SRV") {
		t.Errorf("verdict = %s, gaps = %v, notes = %v", result.Verdict, result.Gaps, result.Notes)
	}
}

func TestARefusalIsNeverTheReasonToStopAsking(t *testing.T) {
	t.Parallel()

	text := header + names(41)
	server := dnstest.Start(t, origin, text+"host30 HTTPS 1 . alpn=h2\n", dnstest.Normal)

	server.FailOnce(origin, dns.TypeHTTPS, dns.RcodeServerFailure)

	for _, index := range []int{0, 1, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19} {
		server.FailOnce(fmt.Sprintf("host%d.example.test.", index), dns.TypeHTTPS, dns.RcodeServerFailure)
	}

	result, err := check.Run(t.Context(), &check.Config{
		Client:  &dnsio.Client{Timeout: 5 * time.Second, Tries: 1},
		Servers: []netip.AddrPort{server.Addr},
		Zone:    zone(t, text), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	found := false

	for _, finding := range result.Findings {
		found = found || finding.Name == "host30.example.test." && finding.Type == dns.TypeHTTPS
	}

	if !found || result.Verdict != check.Different {
		t.Errorf("verdict = %s, the left-over at host30 was not found; notes = %v", result.Verdict, result.Notes)
	}
}

func TestATypeThatWasAnsweredIsNotGivenUpOnWhenItGoesSilent(t *testing.T) {
	t.Parallel()

	text := header + names(30)
	server := dnstest.Start(t, origin, text, dnstest.Normal)

	for index := range 30 {
		if index != 0 && index != 1 {
			server.FailTimes(fmt.Sprintf("host%d.example.test.", index), dns.TypeLOC, dnstest.Silent, 2)
		}
	}

	result, err := check.Run(t.Context(), &check.Config{
		Client:  &dnsio.Client{Timeout: 300 * time.Millisecond, Tries: 1},
		Servers: []netip.AddrPort{server.Addr},
		Zone:    zone(t, text), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	asked := 0

	for _, question := range server.Asked() {
		if strings.HasSuffix(question, " LOC") {
			asked++
		}
	}

	if result.Verdict != check.NotChecked || !strings.Contains(gapsOf(result), "LOC") || asked < 30 {
		t.Errorf("verdict = %s, gaps = %v, %d questions for LOC: it was given up on", result.Verdict, result.Gaps, asked)
	}
}

func TestATypeThatIsRefusedSlowlyIsGivenUpAfterTheBudget(t *testing.T) {
	t.Parallel()

	text := header + names(60)
	server := dnstest.Start(t, origin, text, dnstest.Normal)
	server.RejectSlowly(dns.RcodeRefused, 100*time.Millisecond, dns.TypeHTTPS)

	result, err := check.Run(t.Context(), &check.Config{
		TypeBudget: time.Second,
		Client:     &dnsio.Client{Timeout: 500 * time.Millisecond, Tries: 1},
		Servers:    []netip.AddrPort{server.Addr},
		Zone:       zone(t, text), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	slow := 0

	for _, question := range server.Asked() {
		if strings.HasSuffix(question, " HTTPS") {
			slow++
		}
	}

	bound := 2 * (10 + 8)

	if slow > bound {
		t.Errorf("%d questions of the slow type, more than %d", slow, bound)
	}

	if !strings.Contains(strings.Join(result.Notes, "\n"), "took too long to refuse") {
		t.Errorf("the give up is not said: %v", result.Notes)
	}
}

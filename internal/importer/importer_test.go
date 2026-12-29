package importer_test

import (
	"maps"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnstest"
	"github.com/umpty/zonewant/internal/importer"
)

const (
	subName = "sub.example.test."
	inName  = "in.example.test."
	origin  = "example.test."
	top     = `
@ SOA ns1 host 1 3600 600 86400 300
ns1 A 127.0.0.1
@ NS ns1
www A 192.0.2.1
www SSHFP 1 1 123456789ABCDEF67890123456789ABCDEF67890
`
	sub = "sub NS ns.sub\n"
)

func delegation(address string) string {
	return "ns.sub A " + address + "\n" + sub
}

func build(t *testing.T, names []string, servers ...*dnstest.Server) *importer.Result {
	t.Helper()

	addrs := make([]netip.AddrPort, len(servers))
	for index, server := range servers {
		addrs[index] = server.Addr
	}

	fleet, err := check.Gather(t.Context(), &check.Base{
		Origin: origin, Client: &dnsio.Client{Timeout: 5 * time.Second, Tries: 1}, Servers: addrs,
	})
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}

	answers := fleet.AskAll(t.Context(), importer.Delegations(origin, names))
	delegated := importer.Found(fleet, answers, names)

	for server, found := range fleet.AskAll(t.Context(), importer.Questions(origin, names, delegated)) {
		maps.Copy(answers[server], found)
	}

	return importer.Build(fleet, answers, names, delegated)
}

func TestTheGlueOfADelegationIsWritten(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, top+delegation("192.0.2.77"), dnstest.Normal)
	got := build(t, []string{origin, "www.example.test.", subName}, server)

	if !strings.Contains(got.Text, "ns.sub.example.test.\t300\tIN\tA\t192.0.2.77") || !strings.Contains(got.Text, "sub.example.test.\t300\tIN\tNS") {
		t.Errorf("zone file:\n%s", got.Text)
	}

	if strings.Contains(got.Text, "ns.sub.example.test.\t300\tIN\tA\t192.0.2.77\nns.sub") {
		t.Errorf("a line twice:\n%s", got.Text)
	}
}

func TestGlueThatTheServersDisagreeOnIsLeftOutAndNamed(t *testing.T) {
	t.Parallel()

	one := dnstest.Start(t, origin, top+delegation("192.0.2.77"), dnstest.Normal)
	two := dnstest.Start(t, origin, top+delegation("192.0.2.78"), dnstest.Normal)
	got := build(t, []string{origin, subName}, one, two)

	if strings.Contains(got.Text, "IN\tA\t192.0.2.7") || !strings.Contains(strings.Join(got.Disagree, "\n"), "glue of sub NS") {
		t.Errorf("disagree = %v, zone file:\n%s", got.Disagree, got.Text)
	}
}

func TestARecordWithoutAUsableAnswerOfEveryServerIsLeftOut(t *testing.T) {
	t.Parallel()

	one := dnstest.Start(t, origin, top, dnstest.Normal)
	two := dnstest.Start(t, origin, top, dnstest.Normal)
	two.Reject(dns.RcodeServerFailure, dns.TypeSSHFP)

	got := build(t, []string{origin, "www.example.test."}, one, two)

	if strings.Contains(got.Text, "SSHFP") || !strings.Contains(strings.Join(got.Gaps, "\n"), "www SSHFP") {
		t.Errorf("gaps = %v, zone file:\n%s", got.Gaps, got.Text)
	}

	if !strings.Contains(got.Text, "www.example.test.\t300\tIN\tA\t192.0.2.1") {
		t.Errorf("a record that both gave is missing:\n%s", got.Text)
	}
}

func buildWithGlue(t *testing.T, names []string, servers ...*dnstest.Server) *importer.Result {
	t.Helper()

	addrs := make([]netip.AddrPort, len(servers))
	for index, server := range servers {
		addrs[index] = server.Addr
	}

	fleet, err := check.Gather(t.Context(), &check.Base{
		Origin: origin, Client: &dnsio.Client{Timeout: 5 * time.Second, Tries: 1}, Servers: addrs,
	})
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}

	answers := fleet.AskAll(t.Context(), importer.Delegations(origin, names))
	delegated := importer.Found(fleet, answers, names)

	merge := func(questions []check.Question) {
		for server, found := range fleet.AskAll(t.Context(), questions) {
			maps.Copy(answers[server], found)
		}
	}

	merge(importer.Questions(origin, names, delegated))
	merge(importer.GlueQuestions(fleet, answers, delegated))

	return importer.Build(fleet, answers, names, delegated)
}

const child = "@ SOA ns host 1 3600 600 86400 300\nns A 192.0.2.77\nns AAAA fd00::77\n@ NS ns\n"

func holdingTheChild(t *testing.T) *dnstest.Server {
	t.Helper()

	server := dnstest.Start(t, origin, top, dnstest.Normal)
	server.Add(t, inName, child)

	return server
}

func TestGlueOfAChildThatTheServerAlsoHoldsIsWritten(t *testing.T) {
	t.Parallel()

	got := buildWithGlue(t, []string{origin, inName}, holdingTheChild(t))

	for _, want := range []string{"ns.in.example.test.\t300\tIN\tA\t192.0.2.77", "ns.in.example.test.\t300\tIN\tAAAA\tfd00::77"} {
		if !strings.Contains(got.Text, want) {
			t.Errorf("zone file lacks %q:\n%s", want, got.Text)
		}
	}
}

func TestGlueIsAskedForWhenTheAnswerHasNone(t *testing.T) {
	t.Parallel()

	server := holdingTheChild(t)
	server.WithoutAdditional()

	got := buildWithGlue(t, []string{origin, inName}, server)
	if !strings.Contains(got.Text, "ns.in.example.test.\t300\tIN\tA\t192.0.2.77") || len(got.NoGlue) != 0 {
		t.Errorf("no glue = %v, zone file:\n%s", got.NoGlue, got.Text)
	}
}

func TestANameServerInsideADelegationWithoutAnAddressIsNamed(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, top+"in NS ns.in\n", dnstest.Normal)

	got := buildWithGlue(t, []string{origin, inName}, server)
	if len(got.NoGlue) != 1 || got.NoGlue[0] != "ns.in.example.test" {
		t.Errorf("no glue = %v, zone file:\n%s", got.NoGlue, got.Text)
	}
}

func TestAGlueAddressThatIsAlsoAnAddressOfTheZoneIsWrittenOnce(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, top+"sub NS ns1\n", dnstest.Normal)
	got := buildWithGlue(t, []string{origin, "ns1.example.test.", subName}, server)

	if count := strings.Count(got.Text, "ns1.example.test.\t300\tIN\tA\t127.0.0.1"); count != 1 || got.Records != strings.Count(got.Text, "\n")-2 {
		t.Errorf("the address is written %d times, %d records:\n%s", count, got.Records, got.Text)
	}
}

func TestGlueForNameServersOutsideTheDelegationIsNotACauseToDisagree(t *testing.T) {
	t.Parallel()

	withOutside := dnstest.Start(t, origin, top+"in NS ns.in\nin NS ns1\nns.in A 192.0.2.77\n", dnstest.Normal)
	without := dnstest.Start(t, origin, strings.Replace(top, "ns1 A 127.0.0.1\n", "", 1)+"in NS ns.in\nin NS ns1\nns.in A 192.0.2.77\n", dnstest.Normal)

	got := build(t, []string{origin, inName}, withOutside, without)

	if strings.Contains(strings.Join(got.Disagree, "\n"), "glue of") || !strings.Contains(got.Text, "ns.in.example.test.\t300\tIN\tA\t192.0.2.77") {
		t.Errorf("disagree = %v, zone file:\n%s", got.Disagree, got.Text)
	}
}

const (
	devZone  = "dev NS dns9\n" + "dns9 A 192.0.2.99\n" + "dns9 AAAA fd00::99\n"
	devName  = "dev.example.test."
	sibName  = "sib.example.test."
	dnsNine  = "dns9.example.test."
	siblings = "in NS ns.in\n" + "ns.in A 192.0.2.77\n" + "ns.in AAAA fd00::77\n" + "sib NS ns.in\n"
)

func TestAnAddressInTheZoneOutsideTheDelegationIsWritten(t *testing.T) {
	t.Parallel()

	got := buildWithGlue(t, []string{origin, devName}, dnstest.Start(t, origin, top+devZone, dnstest.Normal))

	for _, want := range []string{dnsNine + "\t300\tIN\tA\t192.0.2.99", dnsNine + "\t300\tIN\tAAAA\tfd00::99"} {
		if !strings.Contains(got.Text, want) {
			t.Errorf("zone file lacks %q:\n%s", want, got.Text)
		}
	}

	if len(got.NoGlue) != 0 {
		t.Errorf("no glue = %v", got.NoGlue)
	}
}

func TestAnAddressOutsideTheDelegationIsAskedForWhenTheReferralHasNone(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, top+devZone, dnstest.Normal)
	server.WithoutAdditional()

	got := buildWithGlue(t, []string{origin, devName}, server)
	if !strings.Contains(got.Text, dnsNine+"\t300\tIN\tA\t192.0.2.99") || len(got.NoGlue) != 0 {
		t.Errorf("no glue = %v, zone file:\n%s", got.NoGlue, got.Text)
	}
}

func TestAnAddressInAnotherDelegationIsWrittenFromTheGlue(t *testing.T) {
	t.Parallel()

	got := buildWithGlue(t, []string{origin, sibName}, dnstest.Start(t, origin, top+siblings, dnstest.Normal))

	if !strings.Contains(got.Text, "ns.in.example.test.\t300\tIN\tA\t192.0.2.77") || !strings.Contains(got.Text, "ns.in.example.test.\t300\tIN\tAAAA\tfd00::77") {
		t.Errorf("zone file:\n%s", got.Text)
	}
}

func TestAnAddressInAnotherDelegationThatNobodyGaveIsNamed(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, top+siblings, dnstest.Normal)
	server.WithoutAdditional()

	got := buildWithGlue(t, []string{origin, sibName}, server)
	if len(got.NoGlue) != 1 || got.NoGlue[0] != "ns.in.example.test" {
		t.Errorf("no glue = %v, zone file:\n%s", got.NoGlue, got.Text)
	}
}

func TestAnAddressInTheZoneThatNoServerKnowsIsNamed(t *testing.T) {
	t.Parallel()

	got := buildWithGlue(t, []string{origin, devName}, dnstest.Start(t, origin, top+"dev NS dns9\n", dnstest.Normal))
	if len(got.NoGlue) != 1 || got.NoGlue[0] != "dns9.example.test" {
		t.Errorf("no glue = %v", got.NoGlue)
	}
}

func TestANameServerInAnotherZoneNeedsNoAddress(t *testing.T) {
	t.Parallel()

	got := buildWithGlue(t, []string{origin, devName}, dnstest.Start(t, origin, top+"dev NS ns.other.test.\n", dnstest.Normal))
	if len(got.NoGlue) != 0 || strings.Contains(got.Text, "other.test.\t300\tIN\tA") {
		t.Errorf("no glue = %v, zone file:\n%s", got.NoGlue, got.Text)
	}
}

func TestAnAddressOutsideTheDelegationThatTheServersDisagreeOnIsLeftOut(t *testing.T) {
	t.Parallel()

	older := top + strings.Replace(devZone, "192.0.2.99", "192.0.2.98", 1)
	newer := top + devZone

	for name, texts := range map[string][2]string{"older first": {older, newer}, "newer first": {newer, older}} {
		for _, names := range [][]string{{origin, devName}, {origin, devName, dnsNine}} {
			one := dnstest.Start(t, origin, texts[0], dnstest.Normal)
			two := dnstest.Start(t, origin, texts[1], dnstest.Normal)
			got := build(t, names, one, two)

			if strings.Contains(got.Text, dnsNine+"\t300\tIN\tA\t") || !strings.Contains(strings.Join(got.Disagree, "\n"), "dev NS") {
				t.Errorf("%s, %d names: disagree = %v, zone file:\n%s", name, len(names), got.Disagree, got.Text)
			}

			if !strings.Contains(got.Text, dnsNine+"\t300\tIN\tAAAA\tfd00::99") {
				t.Errorf("%s: the address that they agree on is missing:\n%s", name, got.Text)
			}
		}
	}
}

func TestEveryKindOfRecordThatImportWritesIsLeftOutWhenAServerLags(t *testing.T) {
	t.Parallel()

	whole := top + devZone
	cases := map[string]struct{ lagging, leftOut string }{
		"A":    {top + "dev NS dns9\n" + "dns9 A 192.0.2.98\n" + "dns9 AAAA fd00::99\n", dnsNine + "\t300\tIN\tA\t"},
		"AAAA": {top + "dev NS dns9\n" + "dns9 A 192.0.2.99\n" + "dns9 AAAA fd00::98\n", dnsNine + "\t300\tIN\tAAAA\t"},
		"NS":   {top + "dev NS dns8\n" + "dns8 A 192.0.2.99\n" + "dns9 A 192.0.2.99\n" + "dns9 AAAA fd00::99\n", "dev.example.test.\t300\tIN\tNS"},
	}

	for kind, each := range cases {
		got := buildWithGlue(t, []string{origin, devName}, dnstest.Start(t, origin, whole, dnstest.Normal), dnstest.Start(t, origin, each.lagging, dnstest.Normal))

		if strings.Contains(got.Text, each.leftOut) || len(got.Disagree) == 0 {
			t.Errorf("%s: disagree = %v, zone file:\n%s", kind, got.Disagree, got.Text)
		}
	}
}

func TestAServerThatGaveNoAddressOutsideTheDelegationDoesNotCount(t *testing.T) {
	t.Parallel()

	one := dnstest.Start(t, origin, top+devZone, dnstest.Normal)
	two := dnstest.Start(t, origin, top+"dev NS dns9\n", dnstest.Normal)
	got := buildWithGlue(t, []string{origin, devName}, one, two)

	if len(got.Disagree) != 0 || !strings.Contains(got.Text, dnsNine+"\t300\tIN\tA\t192.0.2.99") {
		t.Errorf("disagree = %v, zone file:\n%s", got.Disagree, got.Text)
	}
}

func TestAnAddressOutsideTheDelegationThatAServerDidNotAnswerIsLeftOut(t *testing.T) {
	t.Parallel()

	for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
		one := dnstest.Start(t, origin, top+devZone, dnstest.Normal)
		two := dnstest.Start(t, origin, top+devZone, dnstest.Normal)
		one.WithoutAdditional()
		two.WithoutAdditional()
		two.FailTimes(dnsNine, kind, dns.RcodeServerFailure, 100)

		got := buildWithGlue(t, []string{origin, devName}, one, two)

		if strings.Contains(got.Text, dnsNine+"\t300\tIN\t"+dns.TypeToString[kind]+"\t") || !strings.Contains(strings.Join(got.Gaps, "\n"), "dns9 "+dns.TypeToString[kind]) {
			t.Errorf("%s: gaps = %v, zone file:\n%s", dns.TypeToString[kind], got.Gaps, got.Text)
		}
	}
}

func TestAnAddressBelowAnotherDelegationIsNotAskedFor(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, origin, top+siblings, dnstest.Normal)
	buildWithGlue(t, []string{origin, sibName}, server)

	for _, question := range server.Asked() {
		if strings.HasPrefix(question, "ns.in.example.test. ") {
			t.Errorf("asked %q", question)
		}
	}
}

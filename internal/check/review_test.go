package check_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnstest"
	"github.com/umpty/zonewant/internal/rules"
)

const twoNames = "@ NS ns1.example.test.\n@ NS ns2.example.test.\n"

func glueFinding(result *check.Result) *check.Finding {
	for index := range result.Findings {
		if result.Findings[index].Kind == check.Glue {
			return &result.Findings[index]
		}
	}

	return nil
}

func TestAnAddressOfTheZoneThatTheGlueLacksIsAsked(t *testing.T) {
	t.Parallel()

	child := strings.Replace(childZone("ns1.example.test.", "ns2.example.test."), "ns1 A 192.0.2.11", "ns1 A 192.0.2.13", 1)
	setup := newChain(t, child, child)
	setup.servers["192.0.2.13"] = dnstest.Start(t, origin, strings.Replace(child, "www A 192.0.2.10\n", "www A 192.0.2.66\n", 1), dnstest.Normal)

	result := setup.run(t, twoNames+body+"ns1 A 192.0.2.13\nns2 A 192.0.2.12\n")

	if result.Verdict == check.Equal {
		t.Fatalf("verdict = equal, servers = %d, findings = %+v", len(result.Fleet.Servers), result.Findings)
	}

	found := false

	for _, server := range result.Fleet.Servers {
		found = found || server.Addr.Addr().String() == "192.0.2.13"
	}

	if !found || glueFinding(result) == nil {
		t.Errorf("the zone's own address was not asked or the glue difference not said: %+v", result.Findings)
	}
}

func TestAnAddressOfTheZoneThatCannotBeReachedBlocksEqual(t *testing.T) {
	t.Parallel()

	child := childZone("ns1.example.test.", "ns2.example.test.") + "ns1 AAAA 2001:db8::11\n"
	result := newChain(t, child, child).run(t, twoNames+body+"ns1 AAAA 2001:db8::11\n")

	if result.Verdict == check.Equal || result.AsWanted == result.Wanted {
		t.Errorf("verdict = %s, as wanted %d of %d, gaps = %v", result.Verdict, result.AsWanted, result.Wanted, result.Gaps)
	}
}

func TestAnyRuleIsAWantedEntryOfItsOwn(t *testing.T) {
	t.Parallel()

	live := header + "@ A 192.0.2.5\nns1 A 127.0.0.1\n"
	want := header + "@ CNAME lb.example.net.\n"
	behaviors, texts := same(1, live)

	if result := run(t, want, behaviors, texts, "@ CNAME", "any @ A"); result.Verdict != check.Equal {
		t.Errorf("flattened name: verdict = %s, findings = %+v, gaps = %v", result.Verdict, result.Findings, result.Gaps)
	}

	behaviors, texts = same(1, wantText)

	if result := run(t, wantText, behaviors, texts, "any nothere A", "any www MX"); result.Verdict != check.Different {
		t.Errorf("missing record: verdict = %s", result.Verdict)
	}
}

func TestOtherTypesAtNamesOfTheFileAreAsked(t *testing.T) {
	t.Parallel()

	live := wantText + `
sub NS ns.other.test.
sub DS 12345 13 2 49FD46E6C4B45C55D4AC3E3C9A5D3C7F4E3BD1B8D34B3B7A3E3F4A5B6C7D8E9F
www SSHFP 1 1 123456789ABCDEF67890123456789ABCDEF67890
www NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:x@example.test!" .
@ SRV 1 1 5060 sip.example.test.
@ NS ns3.example.test.
`
	want := wantText + "sub NS ns.other.test.\n"
	behaviors, texts := same(1, live)
	result := run(t, want, behaviors, texts)

	kinds := map[string]bool{}

	for _, finding := range result.Findings {
		kinds[finding.Name+" "+typeName(finding.Type)] = true
	}

	for _, name := range []string{"sub.example.test. DS", "www.example.test. SSHFP", "www.example.test. NAPTR", "example.test. SRV", "example.test. NS"} {
		if !kinds[name] {
			t.Errorf("no finding for %s: %v", name, kinds)
		}
	}
}

func TestWhatWasNotAskedIsSaid(t *testing.T) {
	t.Parallel()

	behaviors, texts := same(1, wantText)
	result := run(t, wantText, behaviors, texts)

	if len(result.NotAsked) == 0 || !strings.Contains(strings.Join(result.NotAsked, "\n"), "names that are not in the file") {
		t.Errorf("NotAsked = %v", result.NotAsked)
	}
}

func TestWhenOneServerHoldsTheParentTheParentIsUnknown(t *testing.T) {
	t.Parallel()

	root := dnstest.Start(t, ".", rootText, dnstest.Normal)
	both := dnstest.Start(t, "test.", "@ SOA a.nic.test. host 1 3600 600 86400 300\n@ NS a.nic.test.\n", dnstest.Normal)
	both.Add(t, origin, childZone("ns1.example.test."))

	routes := map[string]*dnstest.Server{rootAddr: root, "192.0.2.2": both, "192.0.2.11": both}
	client := &dnsio.Client{Timeout: 5 * time.Second, Tries: 1, Route: func(server netip.AddrPort) netip.AddrPort {
		if found, ok := routes[server.Addr().String()]; ok {
			return found.Addr
		}

		return netip.AddrPort{}
	}}

	result, err := check.Run(t.Context(), &check.Config{
		Client: client, Resolver: newResolver(client),
		Zone: zone(t, "@ NS ns1.example.test.\n"+body), Rules: rules.New(origin),
	})
	if err != nil {
		t.Fatal(err)
	}

	if result.Fleet.Delegation.Known || !strings.Contains(strings.Join(result.Notes, "\n"), "parent") {
		t.Errorf("known = %v, notes = %v", result.Fleet.Delegation.Known, result.Notes)
	}

	for _, server := range result.Fleet.Servers {
		if server.InParent {
			t.Errorf("%s is said to be in the parent", server.Label)
		}
	}
}

func TestNamesWithEscapesAreTheSameNameOnTheWire(t *testing.T) {
	t.Parallel()

	want := header + "my\\032printer TXT \"x\"\n\\119ww A 192.0.2.1\nwww2 A 192.0.2.2\nplain A 192.0.2.3\n"
	live := header + "my\\032printer TXT \"x\"\nwww A 192.0.2.1\nwww2 A 192.0.2.2\nplain A 192.0.2.3\n"
	behaviors, texts := same(1, live)
	result := run(t, want, behaviors, texts)

	if result.Verdict != check.Equal || result.Unknown != 0 {
		t.Errorf("verdict = %s, unknown = %d, gaps = %v, findings = %+v", result.Verdict, result.Unknown, result.Gaps, result.Findings)
	}
}

func TestACutReplyOverTCPIsNotAMissingRecord(t *testing.T) {
	t.Parallel()

	result := run(t, wantText, []dnstest.Behavior{dnstest.CutAlways}, []string{wantText})
	if result.Verdict != check.NotChecked || len(result.Findings) != 0 {
		t.Errorf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
	}
}

func TestUnusableAnswersAreNeverAsWanted(t *testing.T) {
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

	if result.AsWanted != 0 || result.Unknown != result.Wanted || result.OnReached == result.Wanted {
		t.Errorf("as wanted %d, unknown %d, on reached %d of %d", result.AsWanted, result.Unknown, result.OnReached, result.Wanted)
	}
}

func TestUnreachedNamesNeverCountAsWanted(t *testing.T) {
	t.Parallel()

	extra := childZone("ns1.example.test.", "ns2.example.test.", "ns9.example.test.")
	result := newChain(t, extra, extra).run(t, "@ NS ns1.example.test.\n@ NS ns2.example.test.\n@ NS ns9.example.test.\n"+body)

	if result.AsWanted != 0 || result.Unknown != result.Wanted {
		t.Errorf("as wanted %d, unknown %d of %d", result.AsWanted, result.Unknown, result.Wanted)
	}
}

func TestTheServersReachedAreSaidToBeFine(t *testing.T) {
	t.Parallel()

	result := run(t, wantText, []dnstest.Behavior{dnstest.Normal, dnstest.Normal}, []string{wantText, wantText})
	_ = result

	result = run(t, wantText, []dnstest.Behavior{dnstest.Normal, dnstest.Drop}, []string{wantText, wantText})
	if result.OnReached != result.Wanted || result.AsWanted != 0 {
		t.Errorf("on reached %d, as wanted %d, wanted %d", result.OnReached, result.AsWanted, result.Wanted)
	}
}

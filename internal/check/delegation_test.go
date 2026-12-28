package check_test

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/discover"
	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnstest"
	"github.com/umpty/zonewant/internal/rules"
)

const rootAddr = "192.0.2.1"

const (
	rootText = `
@ SOA a.root. host 1 3600 600 86400 300
@ NS a.root.
test NS a.nic.test.
a.root. A 192.0.2.1
a.nic.test. A 192.0.2.2
`
	tldText = `
@ SOA a.nic.test. host 1 3600 600 86400 300
@ NS a.nic.test.
example NS ns1.example.test.
example NS ns2.example.test.
ns1.example A 192.0.2.11
ns2.example A 192.0.2.12
`
)

type chain struct {
	base    check.Base
	servers map[string]*dnstest.Server
}

func newChain(t *testing.T, child1, child2 string, behaviors ...dnstest.Behavior) *chain {
	t.Helper()

	return newChainWith(t, tldText, child1, child2, behaviors...)
}

func newChainWith(t *testing.T, tld, child1, child2 string, behaviors ...dnstest.Behavior) *chain {
	t.Helper()

	if len(behaviors) == 0 {
		behaviors = []dnstest.Behavior{dnstest.Normal, dnstest.Normal}
	}

	servers := map[string]*dnstest.Server{
		rootAddr:     dnstest.Start(t, ".", rootText, dnstest.Normal),
		"192.0.2.2":  dnstest.Start(t, "test.", tld, dnstest.Normal),
		"192.0.2.11": dnstest.Start(t, origin, child1, behaviors[0]),
		"192.0.2.12": dnstest.Start(t, origin, child2, behaviors[1]),
	}

	route := func(server netip.AddrPort) netip.AddrPort {
		if found, ok := servers[server.Addr().String()]; ok {
			return found.Addr
		}

		return netip.AddrPort{}
	}

	client := &dnsio.Client{Timeout: 5 * time.Second, Tries: 1, Route: route}

	return &chain{
		servers: servers,
		base: check.Base{
			Client:   client,
			Resolver: &discover.Resolver{Client: client, Roots: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")}},
		},
	}
}

func childZone(nameServers ...string) string {
	var text strings.Builder

	text.WriteString("@ SOA ns1 host 1 3600 600 86400 300\n")

	for _, name := range nameServers {
		text.WriteString("@ NS " + name + "\n")
	}

	return text.String() + "ns1 A 192.0.2.11\nns2 A 192.0.2.12\n" + body
}

func (c *chain) run(t *testing.T, want string) *check.Result {
	t.Helper()

	result, err := check.Run(t.Context(), &check.Config{Base: c.base, Zone: zone(t, want), Rules: rules.New(origin)})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	return result
}

func TestFindsEveryServerFromTheParent(t *testing.T) {
	t.Parallel()

	both := childZone("ns1.example.test.", "ns2.example.test.")
	result := newChain(t, both, both).run(t, "@ NS ns1.example.test.\n@ NS ns2.example.test.\n"+body)

	if result.Verdict != check.Equal || len(result.Fleet.Servers) != 2 || !result.Fleet.Delegation.Known {
		t.Fatalf("verdict = %s, servers = %d, gaps = %v, findings = %+v", result.Verdict, len(result.Fleet.Servers), result.Gaps, result.Findings)
	}

	for _, server := range result.Fleet.Servers {
		if !server.InParent || !server.InZone || server.Label != strings.TrimSuffix(server.Host, ".") {
			t.Errorf("server = %+v", server)
		}
	}
}

func TestParentAndZoneDisagreeOnTheNameServers(t *testing.T) {
	t.Parallel()

	stale := childZone("ns1.example.test.")
	result := newChain(t, childZone("ns1.example.test.", "ns2.example.test."), stale).run(t, "@ NS ns1.example.test.\n@ NS ns2.example.test.\n"+body)

	var delegation *check.Finding

	for index := range result.Findings {
		if result.Findings[index].Kind == check.Delegation {
			delegation = &result.Findings[index]
		}
	}

	if result.Verdict != check.Different || delegation == nil || len(delegation.Servers) != 1 || delegation.Servers[0] != "ns2.example.test" {
		t.Errorf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
	}
}

func TestServerNamedOnlyByTheZoneIsAskedToo(t *testing.T) {
	t.Parallel()

	extra := childZone("ns1.example.test.", "ns2.example.test.", "ns3.example.test.") + "ns3 A 192.0.2.13\n"
	setup := newChain(t, extra, extra)
	setup.servers["192.0.2.13"] = dnstest.Start(t, origin, extra, dnstest.Normal)

	result := setup.run(t, "@ NS ns1.example.test.\n@ NS ns2.example.test.\n@ NS ns3.example.test.\n"+body)

	if len(result.Fleet.Servers) != 3 {
		t.Fatalf("servers = %d, want 3", len(result.Fleet.Servers))
	}

	var third *check.Server

	for _, server := range result.Fleet.Servers {
		if server.Host == "ns3.example.test." {
			third = server
		}
	}

	if third == nil || third.InParent || !third.InZone || result.Verdict != check.Different {
		t.Errorf("third = %+v, verdict = %s", third, result.Verdict)
	}
}

func TestServerThatCannotBeFoundBlocksEqual(t *testing.T) {
	t.Parallel()

	extra := childZone("ns1.example.test.", "ns2.example.test.", "ns9.example.test.")
	result := newChain(t, extra, extra).run(t, "@ NS ns1.example.test.\n@ NS ns2.example.test.\n@ NS ns9.example.test.\n"+body)

	if result.Verdict == check.Equal || !strings.Contains(strings.Join(result.Gaps, "\n"), "ns9.example.test") {
		t.Errorf("verdict = %s, gaps = %v", result.Verdict, result.Gaps)
	}
}

func TestNetworkThatAnswersForNobodyGivesNoVerdict(t *testing.T) {
	t.Parallel()

	both := childZone("ns1.example.test.", "ns2.example.test.")
	setup := newChain(t, both, both)
	interceptor := dnstest.Start(t, origin, both, dnstest.Cache)
	route := setup.base.Client.Route
	setup.base.Client.Route = func(server netip.AddrPort) netip.AddrPort {
		if server == check.CanaryAddress() {
			return interceptor.Addr
		}

		return route(server)
	}
	setup.base.Canary = check.CanaryAddress()

	result := setup.run(t, "@ NS ns1.example.test.\n@ NS ns2.example.test.\n"+body+"gone A 192.0.2.99\n")

	if result.Verdict != check.NotChecked || !result.Fleet.Intercepted || len(result.Findings) != 0 ||
		!strings.Contains(result.Fleet.InterceptedBy, "192.0.2.53") {
		t.Errorf("verdict = %s, intercepted = %v (%s), findings = %+v", result.Verdict, result.Fleet.Intercepted, result.Fleet.InterceptedBy, result.Findings)
	}
}

func TestNoInterceptionWhenTheCanaryIsSilent(t *testing.T) {
	t.Parallel()

	both := childZone("ns1.example.test.", "ns2.example.test.")
	setup := newChain(t, both, both)
	setup.base.Canary = check.CanaryAddress()

	result := setup.run(t, "@ NS ns1.example.test.\n@ NS ns2.example.test.\n"+body)
	if result.Verdict != check.Equal || result.Fleet.Intercepted {
		t.Errorf("verdict = %s, intercepted = %v", result.Verdict, result.Fleet.Intercepted)
	}
}

func TestRefusedByOneOfTheDelegatedServers(t *testing.T) {
	t.Parallel()

	both := childZone("ns1.example.test.", "ns2.example.test.")
	result := newChain(t, both, both, dnstest.Normal, dnstest.Refuse).run(t, "@ NS ns1.example.test.\n@ NS ns2.example.test.\n"+body)

	if result.Verdict != check.Different {
		t.Fatalf("verdict = %s, findings = %+v", result.Verdict, result.Findings)
	}

	if got := result.Findings[0]; got.Kind != check.NotServing || got.Servers[0] != "ns2.example.test" {
		t.Errorf("finding = %+v", got)
	}
}

func TestCannotFindServersWhenTheParentIsSilent(t *testing.T) {
	t.Parallel()

	setup := newChain(t, childZone("ns1.example.test."), childZone("ns1.example.test."))
	setup.base.Resolver = &discover.Resolver{Client: setup.base.Client, Roots: nil}

	_, err := check.Run(t.Context(), &check.Config{Base: setup.base, Zone: zone(t, wantText), Rules: rules.New(origin)})
	if err == nil {
		t.Error("no error without a place to start")
	}
}

func TestTooManyAddressesAreRefused(t *testing.T) {
	t.Parallel()

	var parent, glue strings.Builder

	parent.WriteString("@ SOA a.nic.test. host 1 3600 600 86400 300\n@ NS a.nic.test.\n")

	routes := map[string]*dnstest.Server{
		"192.0.2.1": dnstest.Start(t, ".", rootText, dnstest.Normal),
	}

	child := dnstest.Start(t, origin, childZone("ns1.example.test."), dnstest.Normal)

	for index := range 40 {
		fmt.Fprintf(&parent, "example NS ns%d.example.test.\n", index)
		fmt.Fprintf(&glue, "ns%d.example A 192.0.2.%d\n", index, 100+index)

		routes[fmt.Sprintf("192.0.2.%d", 100+index)] = child
	}

	routes["192.0.2.2"] = dnstest.Start(t, "test.", parent.String()+glue.String(), dnstest.Normal)

	client := &dnsio.Client{Timeout: 5 * time.Second, Tries: 1, Route: func(server netip.AddrPort) netip.AddrPort {
		if found, ok := routes[server.Addr().String()]; ok {
			return found.Addr
		}

		return netip.AddrPort{}
	}}

	_, err := check.Run(t.Context(), &check.Config{
		Client: client, Resolver: &discover.Resolver{Client: client, Roots: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")}},
		Zone: zone(t, wantText), Rules: rules.New(origin),
	})
	if !errors.Is(err, check.ErrTooMany) {
		t.Errorf("error = %v, want %v", err, check.ErrTooMany)
	}
}

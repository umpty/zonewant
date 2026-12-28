package discover_test

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/discover"
	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnstest"
)

const rootZone = `
@ SOA a.root. host 1 3600 600 86400 300
@ NS a.root.
com NS a.gtld.com.
net NS a.gtld.net.
a.root. A 192.0.2.1
a.gtld.com. A 192.0.2.2
a.gtld.net. A 192.0.2.3
`

const comZone = `
@ SOA a.gtld.com. host 1 3600 600 86400 300
@ NS a.gtld.com.
example NS ns1.example
example NS ns2.example.net.
alias NS ns.alias.net.
glueless NS ns1.example.net.
ns1.example A 192.0.2.10
`

const netZone = `
@ SOA a.gtld.net. host 1 3600 600 86400 300
@ NS a.gtld.net.
ns2.example A 192.0.2.11
ns1.example A 192.0.2.12
ns.alias CNAME elsewhere.net.
`

func chain(t *testing.T) *discover.Resolver {
	t.Helper()

	root := dnstest.Start(t, ".", rootZone, dnstest.Normal)
	com := dnstest.Start(t, "com.", comZone, dnstest.Normal)
	net := dnstest.Start(t, "net.", netZone, dnstest.Normal)

	routes := map[netip.Addr]netip.AddrPort{
		netip.MustParseAddr("192.0.2.1"): root.Addr,
		netip.MustParseAddr("192.0.2.2"): com.Addr,
		netip.MustParseAddr("192.0.2.3"): net.Addr,
	}

	return &discover.Resolver{
		Client: &dnsio.Client{Timeout: time.Second, Tries: 1, Route: func(server netip.AddrPort) netip.AddrPort { return routes[server.Addr()] }},
		Roots:  []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")},
	}
}

func TestFindsTheDelegationOfTheParent(t *testing.T) {
	t.Parallel()

	got, err := chain(t).Delegation(t.Context(), "example.com.")
	if err != nil {
		t.Fatalf("Delegation: %v", err)
	}

	if !got.Known || got.Parent != "com." || len(got.Hosts) != 2 {
		t.Fatalf("delegation = %+v", got)
	}

	if got.Hosts[0].Name != "ns1.example.com." || len(got.Hosts[0].Addrs) != 1 || len(got.Hosts[1].Addrs) != 0 {
		t.Errorf("hosts = %+v", got.Hosts)
	}
}

func TestFillsHostsWithoutGlue(t *testing.T) {
	t.Parallel()

	resolver := chain(t)

	got, err := resolver.Delegation(t.Context(), "example.com.")
	if err != nil {
		t.Fatal(err)
	}

	hosts, err := resolver.Fill(t.Context(), got.Hosts)
	if err != nil {
		t.Fatalf("Fill: %v", err)
	}

	if hosts[1].Name != "ns2.example.net." || len(hosts[1].Addrs) != 1 || hosts[1].Addrs[0].String() != "192.0.2.11" {
		t.Errorf("hosts = %+v", hosts)
	}
}

func TestReportsNamesThatAreAliases(t *testing.T) {
	t.Parallel()

	resolver := chain(t)

	got, err := resolver.Delegation(t.Context(), "alias.com.")
	if err != nil {
		t.Fatal(err)
	}

	_, err = resolver.Fill(t.Context(), got.Hosts)
	if !errors.Is(err, discover.ErrAlias) {
		t.Errorf("Fill error = %v, want %v", err, discover.ErrAlias)
	}
}

func TestReportsNamesWithoutDelegation(t *testing.T) {
	t.Parallel()

	_, err := chain(t).Delegation(t.Context(), "missing.example.invalid.")
	if !errors.Is(err, discover.ErrNoDelegation) {
		t.Errorf("error = %v, want %v", err, discover.ErrNoDelegation)
	}
}

func TestReportsNamesThatAreNotZones(t *testing.T) {
	t.Parallel()

	_, err := chain(t).Delegation(t.Context(), "www.example.com.")
	if err == nil {
		t.Fatal("no error for a name inside a zone")
	}

	if !errors.Is(err, discover.ErrNotApex) && !errors.Is(err, discover.ErrNoServer) {
		t.Errorf("error = %v", err)
	}
}

func TestKnowsWhenOneServerHoldsParentAndChild(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.com.", "@ SOA ns1 host 1 3600 600 86400 300\n@ NS ns1.example.com.\nns1 A 192.0.2.50\n", dnstest.Normal)
	resolver := &discover.Resolver{
		Client: &dnsio.Client{Timeout: time.Second, Tries: 1},
		Roots:  []netip.AddrPort{server.Addr},
	}

	got, err := resolver.Delegation(t.Context(), "example.com.")
	if err != nil {
		t.Fatal(err)
	}

	hosts, err := resolver.Fill(t.Context(), got.Hosts)
	if err != nil {
		t.Fatal(err)
	}

	if got.Known || len(hosts) != 1 || hosts[0].Addrs[0].String() != "192.0.2.50" {
		t.Errorf("delegation = %+v, hosts = %+v", got, hosts)
	}
}

func TestRecognizesAnswersFromACache(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.com.", "@ SOA ns1 host 1 3600 600 86400 300\n@ NS ns1.example.com.\nns1 A 192.0.2.50\n", dnstest.Cache)
	resolver := &discover.Resolver{
		Client: &dnsio.Client{Timeout: time.Second, Tries: 1},
		Roots:  []netip.AddrPort{server.Addr},
	}

	_, err := resolver.Delegation(t.Context(), "example.com.")
	if !errors.Is(err, discover.ErrIntercepted) {
		t.Errorf("error = %v, want %v", err, discover.ErrIntercepted)
	}
}

func TestReportsRootsThatDoNotAnswer(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, ".", rootZone, dnstest.Drop)
	resolver := &discover.Resolver{
		Client: &dnsio.Client{Timeout: 50 * time.Millisecond, Tries: 1},
		Roots:  []netip.AddrPort{server.Addr},
	}

	_, err := resolver.Delegation(t.Context(), "example.com.")
	if !errors.Is(err, discover.ErrNoServer) {
		t.Errorf("error = %v, want %v", err, discover.ErrNoServer)
	}
}

func TestSkipsRootsThatRefuse(t *testing.T) {
	t.Parallel()

	refuser := dnstest.Start(t, ".", rootZone, dnstest.Refuse)
	root := chain(t)
	root.Roots = append([]netip.AddrPort{refuser.Addr}, root.Roots...)

	route := root.Client.Route
	root.Client.Route = func(server netip.AddrPort) netip.AddrPort {
		if server == refuser.Addr {
			return server
		}

		return route(server)
	}

	if _, err := root.Delegation(t.Context(), "example.com."); err != nil {
		t.Errorf("Delegation: %v", err)
	}
}

func TestNeedsRoots(t *testing.T) {
	t.Parallel()

	_, err := (&discover.Resolver{Client: &dnsio.Client{}}).Delegation(t.Context(), "example.com.")
	if !errors.Is(err, discover.ErrNoRoot) {
		t.Errorf("error = %v, want %v", err, discover.ErrNoRoot)
	}
}

func TestStopsAtItsBudget(t *testing.T) {
	t.Parallel()

	resolver := chain(t)
	resolver.Budget = 1

	_, err := resolver.Delegation(t.Context(), "example.com.")
	if !errors.Is(err, discover.ErrBudget) {
		t.Errorf("error = %v, want %v", err, discover.ErrBudget)
	}
}

func TestFamilyLimitsAddresses(t *testing.T) {
	t.Parallel()

	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")

	for _, test := range []struct {
		family discover.Family
		v4, v6 bool
	}{{discover.Both, true, true}, {discover.IPv4, true, false}, {discover.IPv6, false, true}} {
		if test.family.Allows(v4) != test.v4 || test.family.Allows(v6) != test.v6 {
			t.Errorf("family %d allows wrong addresses", test.family)
		}
	}
}

const gluelessZone = `
@ SOA ns1.example.net. host 1 3600 600 86400 300
@ NS ns1.example.net.
deep NS ns.deep.glueless.com.
ns.deep A 192.0.2.40
`

func TestFollowsReferralsWhoseNameServersHaveNoGlue(t *testing.T) {
	t.Parallel()

	resolver := chain(t)
	glueless := dnstest.Start(t, "glueless.com.", gluelessZone, dnstest.Normal)
	route := resolver.Client.Route
	resolver.Client.Route = func(server netip.AddrPort) netip.AddrPort {
		if server.Addr() == netip.MustParseAddr("192.0.2.12") {
			return glueless.Addr
		}

		return route(server)
	}

	got, err := resolver.Delegation(t.Context(), "deep.glueless.com.")
	if err != nil {
		t.Fatalf("Delegation: %v", err)
	}

	if got.Parent != "glueless.com." || len(got.Hosts) != 1 || got.Hosts[0].Name != "ns.deep.glueless.com." || got.Hosts[0].Addrs[0].String() != "192.0.2.40" {
		t.Errorf("delegation = %+v", got)
	}
}

func TestOnlyTheWantedFamilyIsAsked(t *testing.T) {
	t.Parallel()

	resolver := chain(t)
	resolver.Family = discover.IPv6

	if _, err := resolver.Addrs(t.Context(), "ns2.example.net."); !errors.Is(err, discover.ErrNoServer) && !errors.Is(err, discover.ErrNoRoot) {
		t.Errorf("error = %v, want that no server of the wanted family can be asked", err)
	}

	resolver = chain(t)
	resolver.Family = discover.IPv4

	addrs, err := resolver.Addrs(t.Context(), "ns2.example.net.")
	if err != nil || len(addrs) != 1 {
		t.Errorf("Addrs = %v, %v", addrs, err)
	}
}

func TestAddressesAreCached(t *testing.T) {
	t.Parallel()

	resolver := chain(t)

	if _, err := resolver.Addrs(t.Context(), "ns2.example.net."); err != nil {
		t.Fatal(err)
	}

	used := resolver.Budget

	if _, err := resolver.Addrs(t.Context(), "NS2.example.net"); err != nil || resolver.Budget != used {
		t.Errorf("second lookup: %v", err)
	}
}

func TestAFailedLookupOfOneFamilyIsNotSwallowed(t *testing.T) {
	t.Parallel()

	resolver := chain(t)
	flawed := dnstest.Start(t, "net.", netZone, dnstest.Normal)
	flawed.Reject(dns.RcodeServerFailure, dns.TypeAAAA)

	route := resolver.Client.Route
	resolver.Client.Route = func(server netip.AddrPort) netip.AddrPort {
		if server.Addr() == netip.MustParseAddr("192.0.2.3") {
			return flawed.Addr
		}

		return route(server)
	}

	addrs, err := resolver.Addrs(t.Context(), "ns2.example.net.")
	if len(addrs) != 1 || err == nil || !strings.Contains(err.Error(), "AAAA") {
		t.Errorf("Addrs = %v, %v: the failure of AAAA has to come back with the address", addrs, err)
	}

	if _, again := resolver.Addrs(t.Context(), "ns2.example.net."); again == nil {
		t.Error("an incomplete answer was kept as a complete one")
	}
}

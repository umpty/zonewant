// Package discover finds the name servers of a zone by asking from the root
// down, without the help of a resolver that may keep old answers.
package discover

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnsname"
)

const (
	maxSteps      = 12
	maxTries      = 4
	maxDepth      = 3
	defaultBudget = 120
	dnsPort       = 53
)

// Errors for the ways that finding the servers can end.
var (
	ErrIntercepted  = errors.New("answered without authority: a cache or a network that redirects DNS answers in the place of the name servers")
	ErrNoServer     = errors.New("no name server answered")
	ErrNoDelegation = errors.New("the parent zone has no delegation for this name")
	ErrNotApex      = errors.New("the name is not the top of a zone")
	ErrBudget       = errors.New("too many questions needed")
	ErrNoAddress    = errors.New("name server name has no address")
	ErrAlias        = errors.New("name server name is an alias")
	ErrNoRoot       = errors.New("no root servers to start from")
	ErrRefused      = errors.New("the server does not want to answer")
)

// Family limits the addresses that are used.
type Family int

// The families.
const (
	Both Family = iota
	IPv4
	IPv6
)

// Allows tells whether the address may be used.
func (family Family) Allows(addr netip.Addr) bool {
	switch family {
	case IPv4:
		return addr.Is4() || addr.Is4In6()
	case IPv6:
		return addr.Is6() && !addr.Is4In6()
	case Both:
		return true
	}

	return true
}

// Host is a name server by name, with the addresses it has.
type Host struct {
	Name  string
	Addrs []netip.Addr
}

// Delegation is what the parent zone says about a zone.
type Delegation struct {
	Zone string
	// Parent is the zone that holds the delegation. Known is false when the
	// servers that were asked serve the zone themselves, so that the parent
	// has no view of its own.
	Parent string
	Known  bool
	Hosts  []Host
}

// Resolver walks from the root servers down.
type Resolver struct {
	Client *dnsio.Client
	Roots  []netip.AddrPort
	Family Family
	// Budget is the number of questions one resolver may ask. Zero means 120.
	Budget int

	asked atomic.Int64
	mutex sync.Mutex
	cache map[string][]netip.Addr
}

type referral struct {
	parent string
	cut    string
	hosts  []Host
}

type outcome struct {
	final    *dns.Msg
	referral *referral
}

// Delegation finds the servers that the parent of zone names for it.
func (resolver *Resolver) Delegation(ctx context.Context, zone string) (Delegation, error) {
	zone = dnsname.Canon(zone)

	found, err := resolver.walk(ctx, zone, dns.TypeNS, zone, 0)
	if err != nil {
		return Delegation{}, err
	}

	if found.referral != nil {
		return Delegation{Zone: zone, Parent: found.referral.parent, Known: true, Hosts: found.referral.hosts}, nil
	}

	return resolver.fromAnswer(zone, found.final)
}

func (resolver *Resolver) fromAnswer(zone string, reply *dns.Msg) (Delegation, error) {
	if reply.Rcode == dns.RcodeNameError {
		return Delegation{}, fmt.Errorf("%w: %s", ErrNoDelegation, zone)
	}

	var hosts []Host

	for _, rr := range reply.Answer {
		if ns, ok := rr.(*dns.NS); ok && dnsname.Canon(ns.Hdr.Name) == zone {
			hosts = append(hosts, Host{Name: dnsname.Canon(ns.Ns), Addrs: glue(reply, ns.Ns, resolver.Family)})
		}
	}

	if len(hosts) == 0 {
		return Delegation{}, fmt.Errorf("%w: %s", ErrNotApex, zone)
	}

	return Delegation{Zone: zone, Hosts: hosts}, nil
}

// Fill gives every host without addresses the addresses it has.
func (resolver *Resolver) Fill(ctx context.Context, hosts []Host) ([]Host, error) {
	out := make([]Host, len(hosts))

	var failed []error

	for index, host := range hosts {
		out[index] = host

		if len(host.Addrs) > 0 {
			continue
		}

		addrs, err := resolver.Addrs(ctx, host.Name)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", host.Name, err))
		}

		out[index].Addrs = addrs
	}

	return out, errors.Join(failed...)
}

// Addrs returns the addresses of a host, asked from the root down.
func (resolver *Resolver) Addrs(ctx context.Context, name string) ([]netip.Addr, error) {
	return resolver.lookup(ctx, dnsname.Canon(name), 0)
}

func (resolver *Resolver) lookup(ctx context.Context, name string, depth int) ([]netip.Addr, error) {
	resolver.mutex.Lock()
	cached, ok := resolver.cache[name]
	resolver.mutex.Unlock()

	if ok {
		return cached, nil
	}

	var found []netip.Addr

	var failures []error

	for _, kind := range resolver.addressTypes() {
		got, err := resolver.addrsOfType(ctx, name, kind, depth)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", dns.TypeToString[kind], err))

			continue
		}

		found = append(found, got...)
	}

	if len(found) == 0 && len(failures) == 0 {
		return nil, ErrNoAddress
	}

	found = sorted(found)

	if len(failures) > 0 {
		return found, fmt.Errorf("the addresses of %s are not all known: %w", name, errors.Join(failures...))
	}

	resolver.mutex.Lock()

	if resolver.cache == nil {
		resolver.cache = map[string][]netip.Addr{}
	}

	resolver.cache[name] = found
	resolver.mutex.Unlock()

	return found, nil
}

func (resolver *Resolver) addressTypes() []uint16 {
	switch resolver.Family {
	case IPv4:
		return []uint16{dns.TypeA}
	case IPv6:
		return []uint16{dns.TypeAAAA}
	case Both:
		return []uint16{dns.TypeA, dns.TypeAAAA}
	}

	return []uint16{dns.TypeA, dns.TypeAAAA}
}

func (resolver *Resolver) addrsOfType(ctx context.Context, name string, kind uint16, depth int) ([]netip.Addr, error) {
	found, err := resolver.walk(ctx, name, kind, "", depth)
	if err != nil {
		return nil, err
	}

	var addrs []netip.Addr

	for _, rr := range found.final.Answer {
		if _, alias := rr.(*dns.CNAME); alias {
			return nil, ErrAlias
		}

		if addr := addressOf(rr); addr.IsValid() {
			addrs = append(addrs, addr)
		}
	}

	return addrs, nil
}

func addressOf(rr dns.RR) netip.Addr {
	var raw []byte

	if typed, ok := rr.(*dns.A); ok {
		raw = typed.A
	}

	if typed, ok := rr.(*dns.AAAA); ok {
		raw = typed.AAAA
	}

	addr, _ := netip.AddrFromSlice(raw)

	return addr.Unmap()
}

func (resolver *Resolver) walk(ctx context.Context, name string, kind uint16, stopAt string, depth int) (outcome, error) {
	if len(resolver.Roots) == 0 {
		return outcome{}, ErrNoRoot
	}

	servers := slices.Clone(resolver.Roots)
	servers = slices.DeleteFunc(servers, func(server netip.AddrPort) bool { return !resolver.Family.Allows(server.Addr()) })
	current := "."

	for range maxSteps {
		reply, err := resolver.askAny(ctx, servers, name, kind)
		if err != nil {
			return outcome{}, err
		}

		if reply.Authoritative && (reply.Rcode == dns.RcodeSuccess || reply.Rcode == dns.RcodeNameError) {
			return outcome{final: reply}, nil
		}

		next := referralOf(reply, name, current, resolver.Family)
		if next == nil {
			return outcome{}, notReferral(reply, name)
		}

		if next.cut == stopAt {
			return outcome{referral: next}, nil
		}

		servers, err = resolver.serversOf(ctx, next.hosts, depth)
		if err != nil {
			return outcome{}, err
		}

		current = next.cut
	}

	return outcome{}, fmt.Errorf("%w: following referrals for %s", ErrBudget, name)
}

func notReferral(reply *dns.Msg, name string) error {
	if len(reply.Answer) > 0 || reply.RecursionAvailable || reply.Rcode == dns.RcodeNameError {
		return fmt.Errorf("%w: the reply for %s", ErrIntercepted, name)
	}

	return fmt.Errorf("%w: the reply for %s is neither an answer nor a referral", ErrNoServer, name)
}

func (resolver *Resolver) serversOf(ctx context.Context, hosts []Host, depth int) ([]netip.AddrPort, error) {
	var servers []netip.AddrPort

	for _, host := range hosts {
		for _, addr := range host.Addrs {
			servers = append(servers, netip.AddrPortFrom(addr, dnsPort))
		}
	}

	if len(servers) > 0 {
		sortServers(servers)

		return servers, nil
	}

	if depth >= maxDepth {
		return nil, fmt.Errorf("%w: names of the name servers need too many steps", ErrBudget)
	}

	var last error

	for _, host := range hosts {
		addrs, err := resolver.lookup(ctx, host.Name, depth+1)
		if len(addrs) == 0 {
			last = err

			continue
		}

		for _, addr := range addrs {
			servers = append(servers, netip.AddrPortFrom(addr, dnsPort))
		}

		break
	}

	if len(servers) == 0 {
		return nil, fmt.Errorf("%w: %w", ErrNoServer, errors.Join(last, ErrNoAddress))
	}

	sortServers(servers)

	return servers, nil
}

func (resolver *Resolver) askAny(ctx context.Context, servers []netip.AddrPort, name string, kind uint16) (*dns.Msg, error) {
	budget := resolver.Budget
	if budget <= 0 {
		budget = defaultBudget
	}

	var failures []error

	for index, server := range servers {
		if index >= maxTries {
			break
		}

		if resolver.asked.Add(1) > int64(budget) {
			return nil, ErrBudget
		}

		reply, err := resolver.Client.Ask(ctx, server, name, kind, false)
		if ctx.Err() != nil {
			return nil, fmt.Errorf("asking %s: %w", server, ctx.Err())
		}

		if err == nil {
			err = unusable(reply)
		}

		if err == nil {
			return reply, nil
		}

		failures = append(failures, fmt.Errorf("%s: %w", server, err))
	}

	return nil, fmt.Errorf("%w: %w", ErrNoServer, errors.Join(failures...))
}

func unusable(reply *dns.Msg) error {
	switch reply.Rcode {
	case dns.RcodeRefused, dns.RcodeServerFailure, dns.RcodeNotImplemented, dns.RcodeFormatError:
		return fmt.Errorf("%w: %s", ErrRefused, dns.RcodeToString[reply.Rcode])
	default:
		return nil
	}
}

func referralOf(reply *dns.Msg, name, current string, family Family) *referral {
	if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) > 0 {
		return nil
	}

	var found *referral

	for _, rr := range reply.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok || !deeper(dnsname.Canon(ns.Hdr.Name), name, current) {
			continue
		}

		cut := dnsname.Canon(ns.Hdr.Name)
		if found == nil {
			found = &referral{parent: current, cut: cut}
		}

		if found.cut == cut {
			found.hosts = append(found.hosts, Host{Name: dnsname.Canon(ns.Ns), Addrs: glue(reply, ns.Ns, family)})
		}
	}

	return found
}

func deeper(cut, name, current string) bool {
	return dns.IsSubDomain(cut, name) && cut != current && dns.IsSubDomain(current, cut)
}

func glue(reply *dns.Msg, host string, family Family) []netip.Addr {
	host = dnsname.Canon(host)

	var addrs []netip.Addr

	for _, rr := range reply.Extra {
		if dnsname.Canon(rr.Header().Name) != host {
			continue
		}

		if addr := addressOf(rr); addr.IsValid() && family.Allows(addr) {
			addrs = append(addrs, addr)
		}
	}

	return sorted(addrs)
}

func sorted(addrs []netip.Addr) []netip.Addr {
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		if a.Is4() != b.Is4() {
			if a.Is4() {
				return -1
			}

			return 1
		}

		return a.Compare(b)
	})

	return slices.Compact(addrs)
}

func sortServers(servers []netip.AddrPort) {
	slices.SortStableFunc(servers, func(a, b netip.AddrPort) int {
		if a.Addr().Is4() != b.Addr().Is4() {
			if a.Addr().Is4() {
				return -1
			}

			return 1
		}

		return 0
	})
}

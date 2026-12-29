// Package check asks every name server of a zone and compares the answers
// with the records that are wanted.
package check

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/discover"
	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnsname"
	"github.com/umpty/zonewant/internal/rdata"
)

const (
	defaultParallel = 4
	deadAfter       = 3
	giveUpAfter     = 3
	udpTries        = 2
	// DefaultTypeBudget is the total time of waiting, for one server, after
	// which an unusual type that it never answered is not asked any more.
	DefaultTypeBudget = 20 * time.Second
	maxServers        = 32
	rounds            = 3
	dnsPort           = 53
)

// Errors that stop the work before there is anything to compare.
var (
	ErrNoServers = errors.New("no name server could be asked")
	ErrTooMany   = errors.New("the zone has too many name servers")
)

// Status tells what a name server did when it was asked.
type Status string

// The statuses of a server.
const (
	Answered         Status = "answered"
	Lame             Status = "does not serve the zone"
	NoAnswer         Status = "no answer"
	NotAuthoritative Status = "not authoritative"
	Failed           Status = "failed"
)

// Server is one address of one name server.
type Server struct {
	Label     string
	Host      string
	Addr      netip.AddrPort
	InParent  bool
	InZone    bool
	Status    Status
	Reason    string
	Serial    uint32
	HasSerial bool
	// SOA is the start of authority record the server gave.
	SOA *dns.SOA
	// NS holds the names this server gives for the top of the zone.
	NS []string

	failures   atomic.Int32
	pace       pacer
	mutex      sync.Mutex
	asked      int
	missed     int
	firstErr   string
	types      map[uint16]*typeCount
	stopReason map[uint16]string
	slowest    time.Duration
}

// Question is one name and type that is asked.
type Question struct {
	Name string
	Type uint16
}

// Item is one record of an answer.
type Item struct {
	Value rdata.Value
	TTL   uint32
	RR    dns.RR
}

// Answer is what one server said to one question.
type Answer struct {
	// Problem is empty when the reply can be used.
	Problem string
	Status  Status
	// NoName is set when the server said that the name does not exist.
	NoName bool
	// Referral is set when the server sent the question on to the name servers
	// of a delegation: it holds no answer for the name itself.
	Referral bool
	Items    map[string]Item
	// Glue holds the addresses that a referral gives for its name servers.
	Glue map[string]Item
}

// Base says where to ask.
type Base struct {
	Origin    string
	Client    *dnsio.Client
	Resolver  *discover.Resolver
	Servers   []netip.AddrPort
	Family    discover.Family
	Canary    netip.AddrPort
	PerServer int
	// Rate is the number of questions a second that one server gets. Zero
	// means no limit.
	Rate int
	// Progress, when set, is called once a second while questions are asked,
	// with the number of questions answered and the number to ask.
	Progress func(done, total int)
	// Announce, when set, is called once before the questions are asked, with
	// the number of questions for each server, the number of servers, the
	// number of questions that are open at one time, and the longest time
	// that a reply took so far.
	Announce func(questions, servers, workers int, slowest time.Duration)
	// TypeBudget is the total time that the replies and the silence for one
	// unusual type of one server may take, with no answer among them, before
	// the type is not asked of that server any more. Zero means
	// DefaultTypeBudget.
	TypeBudget time.Duration
}

func (base *Base) typeBudget() time.Duration {
	if base.TypeBudget > 0 {
		return base.TypeBudget
	}

	return DefaultTypeBudget
}

// Fleet is the set of servers of one zone.
type Fleet struct {
	Origin      string
	Servers     []*Server
	Delegation  discover.Delegation
	Explicit    bool
	Family      discover.Family
	Intercepted bool
	// InterceptedBy says what showed it.
	InterceptedBy string
	// Unreached names servers that could not be asked at all, with the reason.
	Unreached []string
	// Glue lists the name servers whose addresses at the parent differ from
	// the addresses in the zone itself.
	Glue []GlueDifference

	base Base
}

// Gather finds the name servers of the zone and asks each of them for the top
// of the zone.
func Gather(ctx context.Context, base *Base) (*Fleet, error) {
	fleet := &Fleet{Origin: dnsname.Canon(base.Origin), base: *base, Explicit: len(base.Servers) > 0, Family: base.Family}

	if err := fleet.find(ctx); err != nil {
		return fleet, err
	}

	canary := startCanary(ctx, base, fleet.Servers)

	fleet.probe(ctx)
	canary.wait(fleet)

	if err := ctx.Err(); err != nil {
		return fleet, fmt.Errorf("stopped: %w", err)
	}

	fleet.judgeInterception()

	return fleet, nil
}

func (fleet *Fleet) find(ctx context.Context) error {
	if fleet.Explicit {
		for _, addr := range fleet.base.Servers {
			if !slices.ContainsFunc(fleet.Servers, func(known *Server) bool { return known.Addr == addr }) {
				fleet.Servers = append(fleet.Servers, &Server{Label: addr.String(), Addr: addr})
			}
		}

		return nil
	}

	delegation, err := fleet.base.Resolver.Delegation(ctx, fleet.Origin)
	if err != nil {
		return fmt.Errorf("find the name servers of %s: %w", fleet.Origin, err)
	}

	fleet.Delegation = delegation

	return fleet.addHosts(ctx, delegation.Hosts, delegation.Known)
}

// GlueDifference is a name server that the parent gives other addresses for
// than the zone itself does.
type GlueDifference struct {
	Host string
	Glue []netip.Addr
	Zone []netip.Addr
}

// addHosts adds every address of every host: the ones the parent gave as glue
// and the ones that the zone itself gives, and notes where they differ.
func (fleet *Fleet) addHosts(ctx context.Context, hosts []discover.Host, parent bool) error {
	for _, host := range hosts {
		fleet.addHost(ctx, host, parent)
	}

	if len(fleet.Servers) > maxServers {
		return fmt.Errorf("%w: more than %d addresses", ErrTooMany, maxServers)
	}

	return nil
}

func (fleet *Fleet) addHost(ctx context.Context, host discover.Host, parent bool) {
	own, err := fleet.base.Resolver.Addrs(ctx, host.Name)
	if err != nil {
		fleet.Unreached = append(fleet.Unreached, host.Name+": "+firstLine(err))
	}

	all := slices.Clone(host.Addrs)

	for _, addr := range own {
		if !slices.Contains(all, addr) {
			all = append(all, addr)
		}
	}

	for _, addr := range all {
		fleet.add(host.Name, netip.AddrPortFrom(addr, dnsPort), parent)
	}

	if len(all) == 0 && err == nil {
		fleet.Unreached = append(fleet.Unreached, host.Name+": no address")
	}

	if err == nil && len(host.Addrs) > 0 && !sameAddrs(host.Addrs, own) {
		fleet.Glue = append(fleet.Glue, GlueDifference{Host: host.Name, Glue: host.Addrs, Zone: own})
	}
}

func sameAddrs(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}

	for _, addr := range a {
		if !slices.Contains(b, addr) {
			return false
		}
	}

	return true
}

func firstLine(err error) string {
	text := err.Error()
	if line, _, found := strings.Cut(text, "\n"); found {
		return line
	}

	return text
}

func (fleet *Fleet) add(host string, addr netip.AddrPort, parent bool) {
	for _, known := range fleet.Servers {
		if known.Addr == addr {
			known.InParent = known.InParent || parent
			known.InZone = known.InZone || !parent

			return
		}
	}

	fleet.Servers = append(fleet.Servers, &Server{
		Label: strings.TrimSuffix(host, ".") + " " + addr.Addr().String(), Host: host, Addr: addr, InParent: parent, InZone: !parent,
	})
}

func (fleet *Fleet) probe(ctx context.Context) {
	done := 0

	for range rounds {
		fresh := fleet.Servers[done:]
		done = len(fleet.Servers)

		var group sync.WaitGroup

		for _, server := range fresh {
			group.Go(func() { fleet.probeOne(ctx, server) })
		}

		group.Wait()

		if fleet.Explicit || ctx.Err() != nil || !fleet.follow(ctx) {
			break
		}
	}

	fleet.markListed()
	fleet.label()
}

// markListed sets InZone for every server that a server of the zone names.
func (fleet *Fleet) markListed() {
	listed := map[string]bool{}

	for _, server := range fleet.Servers {
		for _, name := range server.NS {
			listed[name] = true
		}
	}

	for _, server := range fleet.Servers {
		server.InZone = server.InZone || listed[server.Host]
	}
}

func (fleet *Fleet) follow(ctx context.Context) bool {
	var hosts []discover.Host

	known := map[string]bool{}
	for _, server := range fleet.Servers {
		known[server.Host] = true
	}

	for _, server := range fleet.Servers {
		for _, name := range server.NS {
			if !known[name] {
				known[name] = true
				hosts = append(hosts, discover.Host{Name: name})
			}
		}
	}

	if len(hosts) == 0 {
		return false
	}

	before := len(fleet.Servers)

	if err := fleet.addHosts(ctx, hosts, false); err != nil {
		fleet.Unreached = append(fleet.Unreached, err.Error())
	}

	return len(fleet.Servers) > before
}

func (fleet *Fleet) label() {
	count := map[string]int{}
	for _, server := range fleet.Servers {
		count[server.Host]++
	}

	for _, server := range fleet.Servers {
		if server.Host != "" && count[server.Host] == 1 {
			server.Label = strings.TrimSuffix(server.Host, ".")
		}
	}
}

func (fleet *Fleet) probeOne(ctx context.Context, server *Server) {
	answer := fleet.askOne(ctx, server, Question{Name: fleet.Origin, Type: dns.TypeSOA})
	if answer.Problem != "" {
		server.Status, server.Reason = answer.Status, answer.Problem

		return
	}

	soa := soaOf(answer)
	if soa == nil {
		server.Status, server.Reason = Lame, "is authoritative but has no zone "+strings.TrimSuffix(fleet.Origin, ".")

		return
	}

	server.Status, server.Serial, server.HasSerial, server.SOA = Answered, soa.Serial, true, soa

	names := fleet.askOne(ctx, server, Question{Name: fleet.Origin, Type: dns.TypeNS})
	if names.Problem != "" {
		server.Status, server.Reason = names.Status, names.Problem

		return
	}

	for _, item := range names.Items {
		if ns, ok := item.RR.(*dns.NS); ok {
			server.NS = append(server.NS, dnsname.Canon(ns.Ns))
		}
	}

	slices.Sort(server.NS)
}

func soaOf(answer *Answer) *dns.SOA {
	for _, item := range answer.Items {
		if soa, ok := item.RR.(*dns.SOA); ok {
			return soa
		}
	}

	return nil
}

// Live returns the servers that answered for the zone.
func (fleet *Fleet) Live() []*Server {
	var live []*Server

	for _, server := range fleet.Servers {
		if server.Status == Answered {
			live = append(live, server)
		}
	}

	return live
}

// Complete tells whether every server that was found answered for the zone, or
// was found not to serve it.
func (fleet *Fleet) Complete() bool {
	if len(fleet.Unreached) > 0 {
		return false
	}

	for _, server := range fleet.Servers {
		if server.Status != Answered && server.Status != Lame {
			return false
		}
	}

	return len(fleet.Servers) > 0
}

func (fleet *Fleet) judgeInterception() {
	if len(fleet.Servers) == 0 {
		return
	}

	for _, server := range fleet.Servers {
		if server.Status != NotAuthoritative {
			return
		}
	}

	fleet.Intercepted = true
	fleet.InterceptedBy = "every server that was asked answers without the authority bit: they are caches, or this network answers DNS questions in their place"
}

// AskAll puts every question to every server that answered for the zone, a few at
// a time, and returns what each said.
func (fleet *Fleet) AskAll(ctx context.Context, questions []Question) map[*Server]map[Question]*Answer {
	result := map[*Server]map[Question]*Answer{}
	live := fleet.Live()

	var (
		group sync.WaitGroup
		guard sync.Mutex
		done  atomic.Int64
	)

	if fleet.base.Announce != nil {
		fleet.base.Announce(len(questions), len(live), fleet.workers(), slowest(live))
	}

	stop := fleet.report(&done, len(live)*len(questions))
	defer stop()

	for _, server := range live {
		result[server] = map[Question]*Answer{}
	}

	for _, server := range live {
		tasks := make(chan Question)
		found := result[server]

		workers := fleet.base.PerServer
		if workers <= 0 {
			workers = defaultParallel
		}

		for range workers {
			group.Go(func() {
				for question := range tasks {
					answer := fleet.askOne(ctx, server, question)

					guard.Lock()
					found[question] = answer
					guard.Unlock()
					done.Add(1)
				}
			})
		}

		group.Go(func() {
			defer close(tasks)

			for _, question := range questions {
				select {
				case tasks <- question:
				case <-ctx.Done():
					return
				}
			}
		})
	}

	group.Wait()

	return result
}

// report calls the progress function once a second until stop is called.
func (fleet *Fleet) report(done *atomic.Int64, total int) (stop func()) {
	if fleet.base.Progress == nil {
		return func() {}
	}

	finished := make(chan struct{})
	ended := make(chan struct{})

	go func() {
		defer close(ended)

		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				fleet.base.Progress(int(done.Load()), total)
			case <-finished:
				return
			}
		}
	}()

	return func() {
		close(finished)
		<-ended
	}
}

func (fleet *Fleet) workers() int {
	if fleet.base.PerServer > 0 {
		return fleet.base.PerServer
	}

	return defaultParallel
}

func slowest(live []*Server) time.Duration {
	var slowest time.Duration

	for _, server := range live {
		server.mutex.Lock()
		slowest = max(slowest, server.slowest)
		server.mutex.Unlock()
	}

	return slowest
}

func (fleet *Fleet) askOne(ctx context.Context, server *Server, question Question) *Answer {
	if server.failures.Load() >= deadAfter {
		server.note(question, "not asked: the server stopped answering")

		return &Answer{Problem: "not asked: the server stopped answering", Status: NoAnswer}
	}

	if server.stopped(question.Type) {
		reason := "not asked: this server gave no answer for " + dns.TypeToString[question.Type] + " at the first names"
		server.note(question, reason)

		return &Answer{Problem: reason, Status: NoAnswer}
	}

	if err := server.pace.wait(ctx, fleet.base.Rate); err != nil {
		return &Answer{Problem: "stopped", Status: NoAnswer}
	}

	started := time.Now()
	reply, err := fleet.base.Client.Ask(ctx, server.Addr, question.Name, question.Type, false)

	var answer *Answer

	if err != nil {
		answer = &Answer{Problem: reasonOf(err, server.Addr), Status: NoAnswer}
	} else {
		answer = interpret(reply, fleet.Origin, question)
		server.timed(time.Since(started))
	}

	account(server, question, answer, err, fleet.base.typeBudget(), time.Since(started))

	return answer
}

// account counts the answer. Silence for an unusual type is counted for the
// type and not for the server: after a few names without any answer, the type
// is not asked of that server any more.
func account(server *Server, question Question, answer *Answer, err error, budget, took time.Duration) {
	countType(server, question, answer, err, budget, took)

	if err != nil && !errors.Is(err, dnsio.ErrBadReply) && !Unusual(question.Type) {
		server.failures.Add(1)
	}

	if err == nil {
		server.failures.Store(0)
	}

	if answer.Problem != "" {
		server.note(question, answer.Problem)
	} else {
		server.noteOK()
	}
}

func countType(server *Server, question Question, answer *Answer, err error, budget, took time.Duration) {
	switch {
	case !Unusual(question.Type):
	case answer.Problem == "":
		server.answeredType(question.Type)
	case errors.Is(err, context.Canceled) || errors.Is(err, dnsio.ErrBadReply):
	default:
		server.failedType(question.Type, answer.Problem, took, budget)

		if err != nil {
			server.silentType(question.Type)
		}
	}
}

// Unusual tells whether a type is one that some providers do not answer.
func Unusual(kind uint16) bool {
	switch kind {
	case dns.TypeSRV, dns.TypeSSHFP, dns.TypeNAPTR, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeTLSA, dns.TypeDNAME, dns.TypePTR, dns.TypeLOC, dns.TypeURI:
		return true
	default:
		return false
	}
}

type typeCount struct {
	failed, answered int
	spent            time.Duration
	over             bool
}

func (count *typeCount) given() bool {
	return count.answered == 0 && (count.failed >= giveUpAfter || count.over)
}

func (server *Server) failedType(kind uint16, reason string, took, budget time.Duration) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	if server.types == nil {
		server.types = map[uint16]*typeCount{}
	}

	if server.types[kind] == nil {
		server.types[kind] = &typeCount{}
	}

	count := server.types[kind]

	count.spent += took
	count.over = count.over || count.spent >= budget

	if server.stopReason == nil {
		server.stopReason = map[uint16]string{}
	}

	if _, ok := server.stopReason[kind]; !ok {
		server.stopReason[kind] = reason
	}
}

func (server *Server) silentType(kind uint16) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	server.types[kind].failed++
}

func (server *Server) answeredType(kind uint16) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	if server.types == nil {
		server.types = map[uint16]*typeCount{}
	}

	if server.types[kind] == nil {
		server.types[kind] = &typeCount{}
	}

	server.types[kind].answered++
}

// stopped tells whether the type is not asked of this server any more: it gave
// no answer for it at the first names, and none since.
func (server *Server) stopped(kind uint16) bool {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	count := server.types[kind]

	return count != nil && count.given()
}

// GivenUp returns the types that were not asked any more, with the reason of
// the first failure.
func (server *Server) GivenUp() map[uint16]string {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	out := map[uint16]string{}

	for kind, count := range server.types {
		if count.given() {
			out[kind] = server.stopReason[kind]
		}
	}

	return out
}

// timed keeps the longest time that a reply took.
func (server *Server) timed(took time.Duration) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	server.slowest = max(server.slowest, took)
}

func (server *Server) note(question Question, reason string) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	server.asked++
	server.missed++

	if server.firstErr == "" {
		server.firstErr = dns.TypeToString[question.Type] + ": " + reason
	}
}

func (server *Server) noteOK() {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	server.asked++
}

// Missed returns how many questions got no usable reply, out of how many, and
// the first reason.
func (server *Server) Missed() (missed, asked int, reason string) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	return server.missed, server.asked, server.firstErr
}

func reasonOf(err error, addr netip.AddrPort) string {
	text := err.Error()

	switch {
	case errors.Is(err, context.Canceled):
		return "stopped"
	case addr.Addr().Is6() && (strings.Contains(text, "network is unreachable") || strings.Contains(text, "no route to host")):
		return text + " (there is no IPv6 route from here: --only-ipv4 leaves IPv6 addresses out)"
	default:
		return text
	}
}

func interpret(reply *dns.Msg, origin string, question Question) *Answer {
	name := dnsname.Canon(question.Name)

	switch reply.Rcode {
	case dns.RcodeRefused:
		return &Answer{Problem: "refuses to answer for the zone (REFUSED): a name server that does not have the zone does that, and so does a resolver", Status: Lame}
	case dns.RcodeSuccess, dns.RcodeNameError:
	default:
		return &Answer{Problem: "answers " + dns.RcodeToString[reply.Rcode], Status: Failed}
	}

	if !reply.Authoritative || reply.RecursionAvailable {
		return notAuthoritative(reply, name, question.Type, origin)
	}

	answer := &Answer{Items: map[string]Item{}, NoName: reply.Rcode == dns.RcodeNameError}
	collect(answer, reply.Answer, name, question.Type)

	if question.Type == dns.TypeNS {
		answer.Glue = glueOf(reply, answer)
	}

	return answer
}

func notAuthoritative(reply *dns.Msg, name string, kind uint16, origin string) *Answer {
	if len(reply.Answer) == 0 && reply.Rcode == dns.RcodeSuccess && !reply.RecursionAvailable {
		if cut := cutOf(reply, name); cut != "" {
			if kind == dns.TypeNS && cut == name && name != origin {
				answer := &Answer{Items: map[string]Item{}}
				collect(answer, reply.Ns, name, kind)
				answer.Glue = glueOf(reply, answer)

				return answer
			}

			return &Answer{Problem: "refers to other name servers for " + strings.TrimSuffix(cut, ".") + ": it does not serve the zone", Status: Lame, Referral: true}
		}
	}

	return &Answer{
		Problem: "is not an authoritative name server: it answers without the authority bit, or with recursion available, as a cache or a network that redirects port 53 does",
		Status:  NotAuthoritative,
	}
}

// glueOf collects the addresses that the reply gives for the name servers that
// the answer holds.
func glueOf(reply *dns.Msg, answer *Answer) map[string]Item {
	targets := map[string]bool{}

	for _, item := range answer.Items {
		if ns, ok := item.RR.(*dns.NS); ok {
			targets[dnsname.Canon(ns.Ns)] = true
		}
	}

	glue := map[string]Item{}

	for _, rr := range reply.Extra {
		kind := rr.Header().Rrtype
		if (kind != dns.TypeA && kind != dns.TypeAAAA) || !targets[dnsname.Canon(rr.Header().Name)] {
			continue
		}

		if value, err := rdata.Normalize(rr); err == nil {
			glue[dnsname.Canon(rr.Header().Name)+" "+value.Key] = Item{Value: value, TTL: rr.Header().Ttl, RR: rr}
		}
	}

	return glue
}

func cutOf(reply *dns.Msg, name string) string {
	for _, rr := range reply.Ns {
		if ns, ok := rr.(*dns.NS); ok && dns.IsSubDomain(dnsname.Canon(ns.Hdr.Name), name) {
			return dnsname.Canon(ns.Hdr.Name)
		}
	}

	return ""
}

func collect(answer *Answer, records []dns.RR, name string, kind uint16) {
	for _, rr := range records {
		header := rr.Header()
		if header.Rrtype != kind || dnsname.Canon(header.Name) != name {
			continue
		}

		value, err := rdata.Normalize(rr)
		if err != nil {
			answer.Problem, answer.Status = "sent a record that cannot be read: "+err.Error(), Failed

			return
		}

		answer.Items[value.Key] = Item{Value: value, TTL: header.Ttl, RR: rr}
	}
}

// GiveUpAfter is the number of names after which a type that a server does not
// answer for is not asked of it any more.
func GiveUpAfter() int { return giveUpAfter }

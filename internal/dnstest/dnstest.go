// Package dnstest runs small name servers on the loopback address for tests.
package dnstest

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/dnsname"
)

// Behavior tells how a server answers.
type Behavior int

const (
	defaultTTL = 300
	listeners  = 2
	attempts   = 200
	ownChoice  = 4
	firstPort  = 20000
	lastPort   = 60000

	// answeredBeforeSilence is the number of questions that a DropLater
	// server answers: the two that find out whether it serves the zone.
	answeredBeforeSilence = 2
)

func discard(_ error) {}

// The ways a server can answer.
const (
	Normal Behavior = iota
	Drop
	Refuse
	Cache
	Fail
	TruncateUDP
	DropLater
	Resolver
	Mismatch
	NoEDNS
	CutWithoutTCP
	CutAlways
	MismatchLater
)

// Server is a name server for one or more zones.
type Server struct {
	Addr netip.AddrPort

	data      map[string][]dns.RR
	origins   []string
	behavior  Behavior
	questions atomic.Int64
	mutex     sync.Mutex
	zones     sync.RWMutex
	rejected  map[uint16]int
	once      map[string]*countdown
	delay     time.Duration
	slow      map[uint16]time.Duration
	bare      bool
	asked     []string
	servers   []*dns.Server
}

// Start serves the zone text on a free port of 127.0.0.1, until the test ends.
func Start(tb testing.TB, origin, text string, behavior Behavior) *Server {
	tb.Helper()

	server := &Server{behavior: behavior, data: map[string][]dns.RR{}}
	server.Add(tb, origin, text)

	packet, stream := listen(tb)

	server.Addr = netip.MustParseAddrPort(packet.LocalAddr().String())

	started := make(chan struct{}, listeners)
	notify := func() { started <- struct{}{} }
	handler := dns.HandlerFunc(server.serve)

	server.servers = []*dns.Server{
		{PacketConn: packet, Handler: handler, NotifyStartedFunc: notify},
		{Listener: stream, Handler: handler, NotifyStartedFunc: notify},
	}

	for _, each := range server.servers {
		go func() { discard(each.ActivateAndServe()) }()
	}

	for range server.servers {
		<-started
	}

	if behavior == CutWithoutTCP {
		discard(server.servers[1].Shutdown())
	}

	tb.Cleanup(func() {
		for _, each := range server.servers {
			discard(each.Shutdown())
		}
	})

	return server
}

// listen opens a UDP and a TCP socket on the same free port. The system picks
// the TCP port, and a port that is taken for UDP is skipped.
func listen(tb testing.TB) (net.PacketConn, net.Listener) {
	tb.Helper()

	var config net.ListenConfig

	for attempt := range attempts {
		address := "127.0.0.1:0"
		if attempt >= attempts/ownChoice {
			address = fmt.Sprintf("127.0.0.1:%d", firstPort+rand.IntN(lastPort-firstPort)) //nolint:gosec // a port for a test server, not a secret
		}

		stream, err := config.Listen(tb.Context(), "tcp4", address)
		if err != nil {
			continue
		}

		packet, err := config.ListenPacket(tb.Context(), "udp4", stream.Addr().String())
		if err == nil {
			return packet, stream
		}

		discard(stream.Close())
	}

	tb.Fatalf("no port is free for both UDP and TCP")

	return nil, nil
}

// Add serves another zone as well.
func (server *Server) Add(tb testing.TB, origin, text string) {
	tb.Helper()

	origin = dnsname.Canon(origin)

	server.zones.Lock()
	defer server.zones.Unlock()

	server.origins = append(server.origins, origin)

	parser := dns.NewZoneParser(strings.NewReader(text), origin, "test")
	parser.SetDefaultTTL(defaultTTL)

	for rr, ok := parser.Next(); ok; rr, ok = parser.Next() {
		name := dnsname.Canon(rr.Header().Name)
		server.data[name] = append(server.data[name], rr)
	}

	if err := parser.Err(); err != nil {
		tb.Fatalf("zone text: %v", err)
	}
}

// Questions returns how many questions the server has received.
func (server *Server) Questions() int {
	return int(server.questions.Load())
}

// Asked returns the questions as "name TYPE", in the order they came.
func (server *Server) Asked() []string {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	return append([]string(nil), server.asked...)
}

func (server *Server) serve(writer dns.ResponseWriter, request *dns.Msg) {
	server.questions.Add(1)

	reply := new(dns.Msg)
	reply.SetReply(request)

	if len(request.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		discard(writer.WriteMsg(reply))

		return
	}

	question := request.Question[0]
	name := dnsname.Canon(question.Name)

	server.mutex.Lock()
	server.asked = append(server.asked, name+" "+dns.TypeToString[question.Qtype])
	server.mutex.Unlock()

	server.mutex.Lock()
	wait := server.delay
	server.mutex.Unlock()

	time.Sleep(wait)

	server.zones.RLock()
	pause := server.slow[question.Qtype]
	server.zones.RUnlock()

	time.Sleep(pause)

	server.zones.RLock()
	sent := server.respond(request, reply, name, question.Qtype)
	server.zones.RUnlock()

	if !sent {
		return
	}

	server.disguise(reply, writer.RemoteAddr())

	discard(writer.WriteMsg(reply))
}

// disguise changes the reply as the behavior says: a cache, a resolver, a
// reply to another question, or a reply that is cut over UDP.
func (server *Server) disguise(reply *dns.Msg, from net.Addr) {
	if server.behavior == Cache {
		reply.Authoritative = false
	}

	if server.behavior == Mismatch || server.behavior == MismatchLater && server.questions.Load() > answeredBeforeSilence {
		reply.Question[0].Name = "other.test."
	}

	if server.behavior == Cache || server.behavior == Resolver {
		reply.RecursionAvailable = true
	}

	if server.cuts(from) && len(reply.Answer) > 0 {
		reply.Answer, reply.Truncated = nil, true
	}
}

// cuts tells whether a reply to this asker is cut.
func (server *Server) cuts(from net.Addr) bool {
	_, udp := from.(*net.UDPAddr)

	return server.behavior == CutAlways || udp && (server.behavior == TruncateUDP || server.behavior == CutWithoutTCP)
}

// Silent as a response code makes the server not answer at all.
const Silent = -1

// NoAuthority as a response code makes the server answer without the
// authority bit and with recursion available, as a cache does.
const NoAuthority = -2

type countdown struct{ rcode, times int }

// FailOnce makes the server answer the next question for this name and type
// with the response code, and the ones after it as usual.
func (server *Server) FailOnce(name string, kind uint16, rcode int) {
	server.FailTimes(name, kind, rcode, 1)
}

// FailTimes does the same for the next questions, so that a question that is
// asked again over TCP fails again.
func (server *Server) FailTimes(name string, kind uint16, rcode, times int) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	if server.once == nil {
		server.once = map[string]*countdown{}
	}

	server.once[dnsname.Canon(name)+" "+dns.TypeToString[kind]] = &countdown{rcode: rcode, times: times}
}

func (server *Server) takeOnce(name string, kind uint16) (int, bool) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	key := name + " " + dns.TypeToString[kind]

	left, ok := server.once[key]
	if !ok {
		return 0, false
	}

	left.times--
	if left.times <= 0 {
		delete(server.once, key)
	}

	return left.rcode, true
}

// Delay makes the server wait before it answers, as a far server does.
func (server *Server) Delay(wait time.Duration) {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	server.delay = wait
}

// WithoutAdditional makes the server leave the addresses of name servers out
// of its answers for NS and of its referrals.
func (server *Server) WithoutAdditional() {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	server.bare = true
}

// Reject makes the server answer the types with the response code, as a
// provider does that refuses unusual types.
func (server *Server) Reject(rcode int, kinds ...uint16) {
	server.zones.Lock()
	defer server.zones.Unlock()

	if server.rejected == nil {
		server.rejected = map[uint16]int{}
	}

	for _, kind := range kinds {
		server.rejected[kind] = rcode
	}
}

// RejectSlowly makes the server wait before it answers the types with the
// response code.
func (server *Server) RejectSlowly(rcode int, wait time.Duration, kinds ...uint16) {
	server.Reject(rcode, kinds...)

	server.zones.Lock()
	defer server.zones.Unlock()

	if server.slow == nil {
		server.slow = map[uint16]time.Duration{}
	}

	for _, kind := range kinds {
		server.slow[kind] = wait
	}
}

// refusal tells how the server answers this question when it is told to fail.
func (server *Server) refusal(name string, kind uint16) (int, bool) {
	if rcode, ok := server.rejected[kind]; ok {
		return rcode, true
	}

	return server.takeOnce(name, kind)
}

// respond fills the reply as the behavior says, and tells whether to send it.
func (server *Server) respond(request, reply *dns.Msg, name string, kind uint16) bool {
	if rcode, ok := server.refusal(name, kind); ok {
		reply.Rcode = max(rcode, 0)
		reply.RecursionAvailable = rcode == NoAuthority

		return rcode != Silent
	}

	switch server.behavior {
	case Drop:
		return false
	case DropLater:
		if server.questions.Load() > answeredBeforeSilence {
			return false
		}

		server.answer(reply, name, kind)
	case NoEDNS:
		if request.IsEdns0() != nil {
			reply.Rcode = dns.RcodeFormatError

			return true
		}

		server.answer(reply, name, kind)
	case Refuse:
		reply.Rcode = dns.RcodeRefused
	case Fail:
		reply.Rcode = dns.RcodeServerFailure
	case Normal, Cache, TruncateUDP, CutWithoutTCP, CutAlways, Resolver, Mismatch, MismatchLater:
		server.answer(reply, name, kind)
	}

	return true
}

func (server *Server) isBare() bool {
	server.mutex.Lock()
	defer server.mutex.Unlock()

	return server.bare
}

// addresses puts the addresses of the name servers of the answer in the
// additional section, as a real server does.
func (server *Server) addresses(reply *dns.Msg) {
	for _, rr := range reply.Answer {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}

		for _, glue := range server.data[dnsname.Canon(ns.Ns)] {
			if kind := glue.Header().Rrtype; kind == dns.TypeA || kind == dns.TypeAAAA {
				reply.Extra = append(reply.Extra, glue)
			}
		}
	}
}

func (server *Server) origin(name string) string {
	best := ""

	for _, origin := range server.origins {
		if dns.IsSubDomain(origin, name) && len(origin) > len(best) {
			best = origin
		}
	}

	return best
}

func (server *Server) answer(reply *dns.Msg, name string, kind uint16) {
	origin := server.origin(name)
	if origin == "" {
		reply.Rcode = dns.RcodeRefused

		return
	}

	if cut := server.cut(origin, name); cut != "" && (name != cut || kind != dns.TypeDS) {
		server.refer(reply, cut)

		return
	}

	reply.Authoritative = true
	records := server.data[name]

	reply.Answer = matching(records, kind)
	if len(reply.Answer) > 0 {
		if kind == dns.TypeNS && !server.isBare() {
			server.addresses(reply)
		}

		return
	}

	if len(records) > 0 || server.hasBelow(name) {
		server.nodata(reply, origin)

		return
	}

	server.wildcard(reply, origin, name, kind)
}

func matching(records []dns.RR, kind uint16) []dns.RR {
	var found []dns.RR

	for _, rr := range records {
		if rr.Header().Rrtype == dns.TypeCNAME && kind != dns.TypeCNAME {
			return []dns.RR{rr}
		}

		if rr.Header().Rrtype == kind {
			found = append(found, rr)
		}
	}

	return found
}

func (server *Server) wildcard(reply *dns.Msg, origin, name string, kind uint16) {
	labels := dns.SplitDomainName(name)

	for index := 1; index < len(labels); index++ {
		parent := dns.Fqdn(strings.Join(labels[index:], "."))
		if !dns.IsSubDomain(origin, parent) {
			break
		}

		for _, rr := range server.data["*."+parent] {
			if rr.Header().Rrtype == kind {
				copied := dns.Copy(rr)
				copied.Header().Name = name
				reply.Answer = append(reply.Answer, copied)
			}
		}

		if len(server.data["*."+parent]) > 0 {
			server.nodata(reply, origin)

			return
		}
	}

	reply.Rcode = dns.RcodeNameError
	server.nodata(reply, origin)
}

func (server *Server) nodata(reply *dns.Msg, origin string) {
	if len(reply.Answer) > 0 {
		return
	}

	for _, rr := range server.data[origin] {
		if rr.Header().Rrtype == dns.TypeSOA {
			reply.Ns = append(reply.Ns, rr)
		}
	}
}

func (server *Server) hasBelow(name string) bool {
	for other := range server.data {
		if other != name && dns.IsSubDomain(name, other) {
			return true
		}
	}

	return false
}

func (server *Server) cut(origin, name string) string {
	best := ""

	for owner, records := range server.data {
		if owner == origin || !dns.IsSubDomain(owner, name) || !dns.IsSubDomain(origin, owner) {
			continue
		}

		for _, rr := range records {
			if rr.Header().Rrtype == dns.TypeNS && len(owner) > len(best) {
				best = owner
			}
		}
	}

	return best
}

func (server *Server) refer(reply *dns.Msg, cut string) {
	bare := server.isBare()

	for _, rr := range server.data[cut] {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}

		reply.Ns = append(reply.Ns, rr)

		for _, glue := range server.data[dnsname.Canon(ns.Ns)] {
			if kind := glue.Header().Rrtype; !bare && (kind == dns.TypeA || kind == dns.TypeAAAA) {
				reply.Extra = append(reply.Extra, glue)
			}
		}
	}
}

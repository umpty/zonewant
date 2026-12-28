package dnsio_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/dnsio"
	"github.com/umpty/zonewant/internal/dnstest"
)

const zoneText = `
@ SOA ns1 host 1 3600 600 86400 300
@ NS ns1
www A 192.0.2.1
www A 192.0.2.2
ns1 A 127.0.0.1
`

func TestAsksOverUDP(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.Normal)
	client := &dnsio.Client{Timeout: time.Second}

	reply, err := client.Ask(t.Context(), server.Addr, "WWW.example.test", dns.TypeA, false)
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}

	if !reply.Authoritative || len(reply.Answer) != 2 || reply.RecursionDesired {
		t.Errorf("reply = %v", reply)
	}
}

func TestAsksWithRecursionWhenTold(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.Normal)

	reply, err := (&dnsio.Client{Timeout: time.Second}).Ask(t.Context(), server.Addr, "www.example.test.", dns.TypeA, true)
	if err != nil || !reply.RecursionDesired {
		t.Errorf("Ask: %v, %v", reply, err)
	}
}

func TestFallsBackToTCPWhenCut(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.TruncateUDP)

	reply, err := (&dnsio.Client{Timeout: time.Second}).Ask(t.Context(), server.Addr, "www.example.test.", dns.TypeA, false)
	if err != nil || reply.Truncated || len(reply.Answer) != 2 {
		t.Fatalf("Ask: %v, %v", reply, err)
	}
}

func TestReportsSilence(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.Drop)

	_, err := (&dnsio.Client{Timeout: 100 * time.Millisecond, Tries: 2}).Ask(t.Context(), server.Addr, "www.example.test.", dns.TypeA, false)
	if !errors.Is(err, dnsio.ErrNoAnswer) {
		t.Errorf("error = %v, want %v", err, dnsio.ErrNoAnswer)
	}

	if server.Questions() < 3 {
		t.Errorf("server saw %d questions, want two over UDP and one over TCP", server.Questions())
	}
}

func TestReportsRefusedConnection(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.Normal)
	closed := netip.AddrPortFrom(server.Addr.Addr(), 1)

	_, err := (&dnsio.Client{Timeout: time.Second}).Ask(t.Context(), closed, "www.example.test.", dns.TypeA, false)
	if !errors.Is(err, dnsio.ErrUnreachable) && !errors.Is(err, dnsio.ErrNoAnswer) {
		t.Errorf("error = %v", err)
	}
}

func TestStopsWhenCancelled(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.Drop)
	ctx, cancel := context.WithCancel(t.Context())

	time.AfterFunc(50*time.Millisecond, cancel)

	started := time.Now()

	_, err := (&dnsio.Client{Timeout: 5 * time.Second}).Ask(ctx, server.Addr, "www.example.test.", dns.TypeA, false)
	if err == nil || time.Since(started) > 2*time.Second {
		t.Errorf("error = %v after %v", err, time.Since(started))
	}
}

func TestRouteChangesTheTarget(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.Normal)
	client := &dnsio.Client{
		Timeout: time.Second,
		Route:   func(netip.AddrPort) netip.AddrPort { return server.Addr },
	}

	reply, err := client.Ask(t.Context(), netip.MustParseAddrPort("192.0.2.77:53"), "www.example.test.", dns.TypeA, false)
	if err != nil || len(reply.Answer) != 2 {
		t.Errorf("Ask: %v, %v", reply, err)
	}
}

func TestRefusesAReplyToAnotherQuestion(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.Mismatch)

	_, err := (&dnsio.Client{Timeout: time.Second}).Ask(t.Context(), server.Addr, "www.example.test.", dns.TypeA, false)
	if !errors.Is(err, dnsio.ErrBadReply) {
		t.Errorf("error = %v, want %v", err, dnsio.ErrBadReply)
	}
}

func TestAsksAgainWithoutEDNS(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.NoEDNS)

	reply, err := (&dnsio.Client{Timeout: time.Second}).Ask(t.Context(), server.Addr, "www.example.test.", dns.TypeA, false)
	if err != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 2 {
		t.Errorf("Ask: %v, %v", reply, err)
	}
}

func TestACutReplyThatTCPCannotCompleteIsAnError(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.CutWithoutTCP)

	reply, err := (&dnsio.Client{Timeout: time.Second}).Ask(t.Context(), server.Addr, "www.example.test.", dns.TypeA, false)
	if err == nil || reply != nil {
		t.Errorf("Ask = %v, %v, want an error and no partial reply", reply, err)
	}
}

func TestACutReplyOverTCPIsAnError(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText, dnstest.CutAlways)

	reply, err := (&dnsio.Client{Timeout: time.Second}).Ask(t.Context(), server.Addr, "www.example.test.", dns.TypeA, false)
	if err == nil || reply != nil {
		t.Errorf("Ask = %v, %v, want an error", reply, err)
	}
}

func TestReplyNamesAreComparedOnTheWire(t *testing.T) {
	t.Parallel()

	server := dnstest.Start(t, "example.test.", zoneText+"my\\032printer TXT \"x\"\n", dnstest.Normal)

	reply, err := (&dnsio.Client{Timeout: time.Second}).Ask(t.Context(), server.Addr, "my\\032printer.example.test.", dns.TypeTXT, false)
	if err != nil || len(reply.Answer) != 1 {
		t.Errorf("Ask = %v, %v", reply, err)
	}
}

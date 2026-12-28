// Package dnsio asks one name server one question.
package dnsio

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/dnsname"
)

const (
	advertisedSize = 1232
	receiveSize    = 4096
	defaultTimeout = 2 * time.Second
	defaultTries   = 2
)

// Errors that tell why there is no reply.
var (
	ErrNoAnswer    = errors.New("no answer")
	ErrUnreachable = errors.New("cannot be reached")
	ErrBadReply    = errors.New("reply does not belong to the question")
)

// Client sends questions over UDP and, when the reply is cut or UDP gets no
// answer, over TCP.
type Client struct {
	// Timeout is the time to wait for one reply. Zero means two seconds.
	Timeout time.Duration
	// Tries is the number of UDP questions before TCP is tried. Zero means two.
	Tries int
	// Route, when set, tells where a server address is really reached.
	Route func(netip.AddrPort) netip.AddrPort
}

// Once sends one question over UDP, once, and returns the reply.
func (c *Client) Once(ctx context.Context, server netip.AddrPort, name string, kind uint16, recursion bool) (*dns.Msg, error) {
	return exchange(ctx, "udp", question(name, kind, recursion), c.target(server), c.timeout())
}

// Ask sends one question without recursion, unless recursion is true, and
// returns the reply. A reply that is cut, or no reply over UDP, is followed by
// a question over TCP, and a server that does not know EDNS is asked again
// without it.
func (c *Client) Ask(ctx context.Context, server netip.AddrPort, name string, kind uint16, recursion bool) (*dns.Msg, error) {
	reply, err := c.exchangeAll(ctx, server, question(name, kind, recursion))
	if err == nil && (reply.Rcode == dns.RcodeFormatError || reply.Rcode == dns.RcodeNotImplemented) {
		plain := question(name, kind, recursion)
		plain.Extra = nil

		if again, retryErr := c.exchangeAll(ctx, server, plain); retryErr == nil {
			return again, nil
		}
	}

	return reply, err
}

func (c *Client) exchangeAll(ctx context.Context, server netip.AddrPort, asked *dns.Msg) (*dns.Msg, error) {
	target := c.target(server)

	reply, err := c.udp(ctx, asked, target)
	if err == nil && !reply.Truncated {
		return reply, nil
	}

	if ctx.Err() != nil {
		return nil, fmt.Errorf("ask %s: %w", server, ctx.Err())
	}

	if err != nil && !errors.Is(err, ErrNoAnswer) && !errors.Is(err, ErrUnreachable) {
		return nil, err
	}

	return c.overTCP(ctx, asked, target, err)
}

// overTCP asks again over TCP. udpErr is why UDP did not do, or nil when the
// reply was cut.
func (c *Client) overTCP(ctx context.Context, asked *dns.Msg, target netip.AddrPort, udpErr error) (*dns.Msg, error) {
	over, err := exchange(ctx, "tcp", asked, target, c.timeout())

	switch {
	case err == nil && over.Truncated:
		return nil, fmt.Errorf("%w: the reply was cut over TCP as well", ErrUnreachable)
	case err == nil:
		return over, nil
	case udpErr != nil:
		return nil, udpErr
	default:
		return nil, fmt.Errorf("%w: the reply was cut and TCP failed: %w", ErrUnreachable, err)
	}
}

func (c *Client) timeout() time.Duration {
	if c.Timeout <= 0 {
		return defaultTimeout
	}

	return c.Timeout
}

func (c *Client) target(server netip.AddrPort) netip.AddrPort {
	if c.Route != nil {
		return c.Route(server)
	}

	return server
}

func question(name string, kind uint16, recursion bool) *dns.Msg {
	asked := new(dns.Msg)
	asked.SetQuestion(dns.Fqdn(name), kind)
	asked.RecursionDesired = recursion
	asked.SetEdns0(advertisedSize, false)

	return asked
}

func (c *Client) udp(ctx context.Context, asked *dns.Msg, target netip.AddrPort) (*dns.Msg, error) {
	tries := c.Tries
	if tries <= 0 {
		tries = defaultTries
	}

	var last error

	for range tries {
		reply, err := exchange(ctx, "udp", asked, target, c.timeout())
		if err == nil {
			return reply, nil
		}

		last = err

		if !errors.Is(err, ErrNoAnswer) {
			break
		}
	}

	return nil, last
}

func discard(_ error) {}

func exchange(ctx context.Context, network string, asked *dns.Msg, target netip.AddrPort, timeout time.Duration) (*dns.Msg, error) {
	client := &dns.Client{Net: network, Timeout: timeout, UDPSize: receiveSize}

	conn, err := client.DialContext(ctx, target.String())
	if err != nil {
		return nil, classify(err, timeout)
	}

	defer func() { discard(conn.Close()) }()

	stop := context.AfterFunc(ctx, func() { discard(conn.SetDeadline(time.Unix(1, 0))) })
	defer stop()

	reply, _, err := client.ExchangeWithConnContext(ctx, asked.Copy(), conn)
	if err != nil {
		return nil, classify(err, timeout)
	}

	if !reply.Response || len(reply.Question) != 1 ||
		reply.Question[0].Qtype != asked.Question[0].Qtype ||
		!dnsname.Same(reply.Question[0].Name, asked.Question[0].Name) {
		return nil, ErrBadReply
	}

	return reply, nil
}

func classify(err error, timeout time.Duration) error {
	var network net.Error

	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return fmt.Errorf("%w within %s", ErrNoAnswer, timeout)
	}

	var operation *net.OpError
	if errors.As(err, &operation) && operation.Err != nil {
		return fmt.Errorf("%w: %w", ErrUnreachable, operation.Err)
	}

	return fmt.Errorf("%w: %w", ErrUnreachable, err)
}

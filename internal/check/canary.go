package check

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const canaryTimeout = 1500 * time.Millisecond

// CanaryAddress is an address that is reserved for documentation (RFC 5737)
// and so has no name server. A reply from it means that the network answers
// DNS questions in the place of the address that was asked.
func CanaryAddress() netip.AddrPort {
	return netip.MustParseAddrPort("192.0.2.53:53")
}

type canary struct {
	group sync.WaitGroup
	reply string
}

func startCanary(ctx context.Context, base *Base, servers []*Server) *canary {
	watch := &canary{}

	if !base.Canary.IsValid() || onlyLocal(servers) {
		return watch
	}

	client := *base.Client
	client.Timeout = canaryTimeout

	watch.group.Go(func() {
		reply, err := client.Once(ctx, base.Canary, ".", dns.TypeNS, true)
		if err == nil && reply != nil {
			watch.reply = fmt.Sprintf("this network answers DNS questions in the place of name servers: a question to %s, which has no name server, was answered", base.Canary.Addr())
		}
	})

	return watch
}

func (watch *canary) wait(fleet *Fleet) {
	watch.group.Wait()

	if watch.reply != "" {
		fleet.Intercepted = true
		fleet.InterceptedBy = watch.reply
	}
}

func onlyLocal(servers []*Server) bool {
	for _, server := range servers {
		if !server.Addr.Addr().IsLoopback() {
			return false
		}
	}

	return len(servers) > 0
}

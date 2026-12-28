package discover

import (
	"math/rand/v2"
	"net/netip"
)

// RootServers returns the addresses of the root servers (named.root of
// 2026-12-28, https://www.internic.net/domain/named.root), IPv4 first. The
// order within each family is random, so that no root server gets all the
// questions.
func RootServers() []netip.AddrPort {
	v4 := []string{
		"198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4",
		"198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33",
	}
	v6 := []string{
		"2001:503:ba3e::2:30", "2801:1b8:10::b", "2001:500:2::c", "2001:500:2d::d", "2001:500:a8::e", "2001:500:2f::f", "2001:500:12::d0d",
		"2001:500:1::53", "2001:7fe::53", "2001:503:c27::2:30", "2001:7fd::1", "2001:500:9f::42", "2001:dc3::35",
	}

	servers := make([]netip.AddrPort, 0, len(v4)+len(v6))

	for _, list := range [][]string{v4, v6} {
		rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })

		for _, text := range list {
			servers = append(servers, netip.AddrPortFrom(netip.MustParseAddr(text), dnsPort))
		}
	}

	return servers
}

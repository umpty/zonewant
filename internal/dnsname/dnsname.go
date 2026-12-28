// Package dnsname gives a domain name one spelling, the one that comes out of
// its wire form, so that \032, \ and \032 and a plain space are the same name.
package dnsname

import "github.com/miekg/dns"

const (
	maxName = 255
	upperA  = 'A'
	upperZ  = 'Z'
	shift   = 'a' - 'A'
)

// Canon returns the name in lower case, with a final dot, spelled the way the
// wire form of the name is spelled. A text that is no name comes back as
// dns.CanonicalName gives it.
func Canon(name string) string {
	fallback := dns.CanonicalName(name)
	buffer := make([]byte, maxName+1)

	end, err := dns.PackDomainName(dns.Fqdn(name), buffer, 0, nil, false)
	if err != nil {
		return fallback
	}

	wire := buffer[:end]

	for index, char := range wire {
		if char >= upperA && char <= upperZ {
			wire[index] = char + shift
		}
	}

	spelled, _, err := dns.UnpackDomainName(wire, 0)
	if err != nil {
		return fallback
	}

	return spelled
}

// Same tells whether two texts are the same name.
func Same(a, b string) bool {
	return Canon(a) == Canon(b)
}

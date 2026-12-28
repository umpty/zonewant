// Package zonefile reads a zone file into the records that are compared.
package zonefile

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/dnsname"
	"github.com/umpty/zonewant/internal/rdata"
)

const (
	// MaxBytes is the largest zone file that is read.
	MaxBytes = 16 << 20
	// MaxRecords is the largest number of records that is read.
	MaxRecords = 100000
	defaultTTL = 3600
	soaSearch  = 1000

	byteOrderMark = "\xef\xbb\xbf"
)

// Errors that a caller can tell apart.
var (
	ErrNoOrigin = errors.New("cannot tell which zone this is: give --origin or start the file with $ORIGIN")
	ErrTooLarge = errors.New("zone file is too large")
	ErrOutside  = errors.New("record is outside the zone")
	ErrClass    = errors.New("only class IN is supported")
	ErrInclude  = errors.New("$INCLUDE is refused, because it would read other files: put the records in this file")
)

// Record is one record that the zone is meant to hold.
type Record struct {
	Name  string
	Type  uint16
	Value rdata.Value
	TTL   uint32
}

// Zone is a zone file after reading.
type Zone struct {
	Origin   string
	Records  []Record
	Warnings []string
	// DNSSEC counts records of DNSSEC types that are left out, SOA the
	// start of authority records, Glue the records below a delegation.
	DNSSEC, SOA, Glue int
}

var originDirective = regexp.MustCompile(`(?m)^\$ORIGIN[ \t]+([^ \t;\r\n]+)`)

// Origin returns the zone a file is for: the explicit one, otherwise the owner
// of the SOA record, otherwise the first absolute $ORIGIN of the file,
// otherwise the file name without .zone or .db.
func Origin(data []byte, file, explicit string) (string, error) {
	data = bytes.TrimPrefix(data, []byte(byteOrderMark))

	switch {
	case explicit != "":
		return finish(explicit)
	case soaOwner(data, file) != "":
		return finish(soaOwner(data, file))
	case originDirective.Match(data):
		name := string(originDirective.FindSubmatch(data)[1])
		if dns.IsFqdn(name) {
			return finish(name)
		}
	}

	base := filepath.Base(file)
	for _, suffix := range []string{".zone", ".db"} {
		base = strings.TrimSuffix(base, suffix)
	}

	if file == "-" || base == "" || !strings.Contains(base, ".") {
		return "", ErrNoOrigin
	}

	return finish(base)
}

// soaOwner returns the owner of the first SOA record, or nothing.
func soaOwner(data []byte, file string) string {
	start := "."

	if originDirective.Match(data) {
		if name := string(originDirective.FindSubmatch(data)[1]); dns.IsFqdn(name) {
			start = name
		}
	}

	parser := dns.NewZoneParser(bytes.NewReader(data), start, file)
	parser.SetDefaultTTL(defaultTTL)

	for range soaSearch {
		rr, ok := parser.Next()
		if !ok {
			return ""
		}

		if rr.Header().Rrtype == dns.TypeSOA && rr.Header().Name != "." {
			return rr.Header().Name
		}
	}

	return ""
}

func finish(name string) (string, error) {
	name = dnsname.Canon(name)
	if _, ok := dns.IsDomainName(name); !ok || name == "." {
		return "", fmt.Errorf("%w: %q is not a zone name", ErrNoOrigin, name)
	}

	return name, nil
}

// Parse reads the zone file in data.
func Parse(data []byte, file, origin string) (*Zone, error) {
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("%w: %d bytes, the limit is %d", ErrTooLarge, len(data), MaxBytes)
	}

	data = bytes.TrimPrefix(data, []byte(byteOrderMark))
	zone := &Zone{Origin: origin}
	parser := dns.NewZoneParser(bytes.NewReader(data), origin, file)
	parser.SetDefaultTTL(defaultTTL)
	seen := map[string]bool{}
	count := 0

	for rr, ok := parser.Next(); ok; rr, ok = parser.Next() {
		count++

		if count > MaxRecords {
			return nil, fmt.Errorf("%w: more than %d records", ErrTooLarge, MaxRecords)
		}

		if err := zone.add(rr, seen); err != nil {
			return nil, err
		}
	}

	if err := parser.Err(); err != nil {
		return nil, readError(err)
	}

	zone.finish()

	return zone, nil
}

func readError(err error) error {
	if strings.Contains(err.Error(), "$INCLUDE") {
		return fmt.Errorf("%w: %w", ErrInclude, err)
	}

	return fmt.Errorf("zone file: %w", err)
}

func (zone *Zone) add(rr dns.RR, seen map[string]bool) error {
	header := rr.Header()
	name := dnsname.Canon(header.Name)

	if header.Class != dns.ClassINET {
		return fmt.Errorf("%w: %s", ErrClass, name)
	}

	if !dns.IsSubDomain(zone.Origin, name) {
		return fmt.Errorf("%w: %s is not in %s", ErrOutside, name, zone.Origin)
	}

	switch header.Rrtype {
	case dns.TypeSOA:
		zone.SOA++

		return nil
	case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeDNSKEY, dns.TypeCDS, dns.TypeCDNSKEY:
		zone.DNSSEC++

		return nil
	case dns.TypeDS:
		if name == zone.Origin {
			zone.DNSSEC++

			return nil
		}
	}

	value, err := rdata.Normalize(rr)
	if err != nil {
		return fmt.Errorf("zone file: %w", err)
	}

	key := name + " " + value.Key
	if seen[key] {
		return nil
	}

	seen[key] = true
	zone.Records = append(zone.Records, Record{Name: name, Type: header.Rrtype, Value: value, TTL: header.Ttl})
	zone.warnTarget(name, header.Rrtype, rr)

	return nil
}

func (zone *Zone) warnTarget(name string, kind uint16, rr dns.RR) {
	target := dnsname.Canon(targetOf(rr))
	if target != "." && strings.HasSuffix(strings.TrimSuffix(target, zone.Origin), "."+zone.Origin) {
		zone.Warnings = append(zone.Warnings, fmt.Sprintf(
			"%s %s: the target %s has the name of the zone twice, a final dot is probably missing",
			name, dns.TypeToString[kind], target,
		))
	}
}

func targetOf(rr dns.RR) string {
	if typed, ok := rr.(*dns.MX); ok {
		return typed.Mx
	}

	if typed, ok := rr.(*dns.CNAME); ok {
		return typed.Target
	}

	if typed, ok := rr.(*dns.NS); ok {
		return typed.Ns
	}

	if typed, ok := rr.(*dns.SRV); ok {
		return typed.Target
	}

	if typed, ok := rr.(*dns.PTR); ok {
		return typed.Ptr
	}

	return ""
}

func (zone *Zone) finish() {
	cuts := map[string]bool{}

	for _, record := range zone.Records {
		if record.Type == dns.TypeNS && record.Name != zone.Origin {
			cuts[record.Name] = true
		}
	}

	kept := zone.Records[:0]

	for _, record := range zone.Records {
		if below(record, cuts) {
			zone.Glue++

			continue
		}

		kept = append(kept, record)
	}

	zone.Records = kept
	zone.warnCNAME()
}

func below(record Record, cuts map[string]bool) bool {
	for name := range cuts {
		if !dns.IsSubDomain(name, record.Name) {
			continue
		}

		if record.Name == name && (record.Type == dns.TypeNS || record.Type == dns.TypeDS) {
			continue
		}

		return true
	}

	return false
}

func (zone *Zone) warnCNAME() {
	types := map[string]map[uint16]bool{}

	for _, record := range zone.Records {
		if types[record.Name] == nil {
			types[record.Name] = map[uint16]bool{}
		}

		types[record.Name][record.Type] = true
	}

	var names []string

	for name, kinds := range types {
		if kinds[dns.TypeCNAME] && len(kinds) > 1 {
			names = append(names, name)
		}
	}

	slices.Sort(names)

	for _, name := range names {
		zone.Warnings = append(zone.Warnings, name+" has a CNAME and other records: a name with a CNAME can hold nothing else")
	}
}

// Delegations returns the names below the origin that the zone hands to other
// name servers.
func (zone *Zone) Delegations() []string {
	var names []string

	for _, record := range zone.Records {
		if record.Type == dns.TypeNS && record.Name != zone.Origin {
			names = append(names, record.Name)
		}
	}

	return names
}

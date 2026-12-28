// Package rules holds what the user wants left alone or loosened.
package rules

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/dnsname"
)

const (
	anyWord     = "any"
	maxLines    = 10000
	maxLineSize = 1 << 16
	wildcard    = "*"
	anyFields   = 3
	typedFields = 2
)

// Errors for lines that cannot be used.
var (
	ErrLine      = errors.New("rule is not NAME, NAME TYPE or any NAME TYPE")
	ErrTooMany   = errors.New("too many rules")
	ErrWholeZone = errors.New("a rule for the whole zone would leave nothing to compare")
)

type rule struct {
	full  string
	name  []string
	kind  uint16
	typed bool
}

// Set is a list of rules for one zone.
type Set struct {
	origin string
	ignore []rule
	any    []rule
}

// New returns an empty set for the zone origin.
func New(origin string) *Set {
	return &Set{origin: dnsname.Canon(origin)}
}

// Add adds one rule. Without a type, a name and everything below it is left
// alone. With a type, only that type at that name is left alone. A line that
// starts with any asks only that some record of the type exists.
func (set *Set) Add(line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}

	loosen := len(fields) == anyFields && strings.EqualFold(fields[0], anyWord)
	if loosen {
		fields = fields[1:]
	}

	parsed, err := set.parse(fields)
	if err != nil {
		return fmt.Errorf("%w: %q", err, line)
	}

	switch {
	case loosen:
		set.any = append(set.any, parsed)
	default:
		set.ignore = append(set.ignore, parsed)
	}

	return nil
}

func (set *Set) parse(fields []string) (rule, error) {
	if len(fields) == 0 || len(fields) > typedFields {
		return rule{}, ErrLine
	}

	name := fields[0]

	switch {
	case name == "@":
		name = set.origin
	case !strings.HasSuffix(name, "."):
		name += "." + set.origin
	}

	name = dnsname.Canon(name)
	if _, ok := dns.IsDomainName(name); !ok {
		return rule{}, ErrLine
	}

	parsed := rule{full: name, name: dns.SplitDomainName(name)}

	if len(fields) == typedFields {
		kind, ok := dns.StringToType[strings.ToUpper(fields[1])]
		if !ok {
			return rule{}, ErrLine
		}

		parsed.kind, parsed.typed = kind, true
	}

	if !parsed.typed && name == set.origin {
		return rule{}, ErrWholeZone
	}

	return parsed, nil
}

// Read adds the rules of a file, one per line. Text after ; or # is ignored.
func (set *Set) Read(reader io.Reader) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(nil, maxLineSize)

	for count := 0; scanner.Scan(); count++ {
		if count >= maxLines {
			return ErrTooMany
		}

		line := scanner.Text()
		if cut := strings.IndexAny(line, ";#"); cut >= 0 {
			line = line[:cut]
		}

		if err := set.Add(line); err != nil {
			return err
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read rules: %w", err)
	}

	return nil
}

// Ignored tells whether records of this name and type are left alone.
func (set *Set) Ignored(name string, kind uint16) bool {
	labels := dns.SplitDomainName(dnsname.Canon(name))

	for _, candidate := range set.ignore {
		switch {
		case candidate.typed && candidate.kind == kind && same(candidate.name, labels):
			return true
		case !candidate.typed && below(candidate.name, labels):
			return true
		}
	}

	return false
}

// Target is a name and a type that a rule asks to exist.
type Target struct {
	Name string
	Type uint16
}

// Any lists the types that a rule asks to exist, in the order of the rules. A
// rule with a star loosens the names of the file that it matches, and asks
// nothing of its own: it is not in the list.
func (set *Set) Any() []Target {
	out := make([]Target, 0, len(set.any))

	for _, each := range set.any {
		if !slices.Contains(each.name, wildcard) {
			out = append(out, Target{Name: each.full, Type: each.kind})
		}
	}

	return out
}

// Exists tells whether only the existence of a record of this type at this
// name is asked.
func (set *Set) Exists(name string, kind uint16) bool {
	labels := dns.SplitDomainName(dnsname.Canon(name))

	for _, candidate := range set.any {
		if candidate.kind == kind && same(candidate.name, labels) {
			return true
		}
	}

	return false
}

func same(pattern, labels []string) bool {
	if len(pattern) != len(labels) {
		return false
	}

	for index, label := range pattern {
		if label != wildcard && label != labels[index] {
			return false
		}
	}

	return true
}

func below(pattern, labels []string) bool {
	if len(labels) < len(pattern) {
		return false
	}

	return same(pattern, labels[len(labels)-len(pattern):])
}

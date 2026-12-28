// Package importer writes a zone file from what the name servers answer for a
// list of names.
package importer

import (
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/render"
)

// Result is a zone file and what could not be put in it.
type Result struct {
	// Text is the zone file.
	Text string
	// Records is the number of records in it.
	Records int
	// Disagree names the questions on which the servers gave other answers.
	Disagree []string
	// Gaps names the questions that got no usable reply.
	Gaps []string
	// Wildcards names records that are the answer of a wildcard.
	Wildcards []string
}

// Questions lists what is asked for the names: every common type, and for the
// zone itself the name servers as well. The wildcard of the zone is asked
// too, to find names that only exist through it.
func Questions(origin string, names []string) []check.Question {
	seen := map[check.Question]bool{}

	var questions []check.Question

	add := func(name string, kind uint16) {
		question := check.Question{Name: name, Type: kind}
		if !seen[question] {
			seen[question] = true
			questions = append(questions, question)
		}
	}

	for _, name := range names {
		for _, kind := range check.ProbeTypes(name) {
			add(name, kind)
		}

		add(name, dns.TypeNS)
	}

	for _, kind := range check.ProbeTypes("*." + origin) {
		add("*."+origin, kind)
	}

	return questions
}

// Followups names the name servers of the zone that are inside the zone and
// not yet among the names: a zone file needs their addresses.
func Followups(fleet *check.Fleet, answers map[*check.Server]map[check.Question]*check.Answer, names []string) []string {
	var more []string

	for _, server := range fleet.Live() {
		for _, item := range answers[server][check.Question{Name: fleet.Origin, Type: dns.TypeNS}].Items {
			ns, ok := item.RR.(*dns.NS)
			if !ok {
				continue
			}

			target := dns.CanonicalName(ns.Ns)
			if dns.IsSubDomain(fleet.Origin, target) && !slices.Contains(names, target) && !slices.Contains(more, target) {
				more = append(more, target)
			}
		}
	}

	slices.Sort(more)

	return more
}

// Build writes the zone file of the records that every server agrees on.
func Build(fleet *check.Fleet, answers map[*check.Server]map[check.Question]*check.Answer, names []string) *Result {
	result := &Result{}
	live := fleet.Live()

	var lines []line

	listed := slices.Contains(names, "*."+fleet.Origin)

	for _, question := range Questions(fleet.Origin, names) {
		if question.Name == "*."+fleet.Origin && !listed {
			continue
		}

		items, state := agree(live, answers, question)

		switch state {
		case stateGap:
			result.Gaps = append(result.Gaps, label(question, fleet.Origin))
		case stateDiffer:
			result.Disagree = append(result.Disagree, label(question, fleet.Origin))
		case stateSame:
			lines = append(lines, linesOf(items)...)

			if wildcard(fleet, live, answers, question, items) {
				result.Wildcards = append(result.Wildcards, label(question, fleet.Origin))
			}
		}
	}

	result.Records = len(lines)
	result.Text = text(fleet, live, lines)

	return result
}

type line struct {
	name string
	kind uint16
	key  string
	text string
}

type state int

const (
	stateSame state = iota
	stateGap
	stateDiffer
)

func label(question check.Question, origin string) string {
	return render.Name(question.Name, origin) + " " + render.TypeName(question.Type)
}

func agree(live []*check.Server, answers map[*check.Server]map[check.Question]*check.Answer, question check.Question) ([]check.Item, state) {
	var first *check.Answer

	for _, server := range live {
		answer := answers[server][question]
		if answer == nil || answer.Problem != "" {
			return nil, stateGap
		}

		if first == nil {
			first = answer

			continue
		}

		if !sameItems(first, answer) {
			return nil, stateDiffer
		}
	}

	if first == nil {
		return nil, stateGap
	}

	items := make([]check.Item, 0, len(first.Items))
	for _, item := range first.Items {
		items = append(items, item)
	}

	return items, stateSame
}

func sameItems(a, b *check.Answer) bool {
	if len(a.Items) != len(b.Items) {
		return false
	}

	for key := range a.Items {
		if _, ok := b.Items[key]; !ok {
			return false
		}
	}

	return true
}

func wildcard(fleet *check.Fleet, live []*check.Server, answers map[*check.Server]map[check.Question]*check.Answer, question check.Question, items []check.Item) bool {
	star := check.Question{Name: "*." + fleet.Origin, Type: question.Type}

	if len(live) == 0 || len(items) == 0 || !childOf(question.Name, fleet.Origin) || question.Name == star.Name {
		return false
	}

	answer := answers[live[0]][star]
	if answer == nil || answer.Problem != "" || len(answer.Items) != len(items) {
		return false
	}

	for _, item := range items {
		if _, ok := answer.Items[item.Value.Key]; !ok {
			return false
		}
	}

	return true
}

func childOf(name, origin string) bool {
	_, parent, _ := strings.Cut(name, ".")

	return parent == origin
}

func linesOf(items []check.Item) []line {
	out := make([]line, 0, len(items))

	for _, item := range items {
		record := dns.Copy(item.RR)
		record.Header().Name = dns.CanonicalName(record.Header().Name)

		out = append(out, line{name: record.Header().Name, kind: record.Header().Rrtype, key: item.Value.Key, text: record.String()})
	}

	return out
}

func compareLines(a, b line, origin string) int {
	switch {
	case a.name == b.name && a.kind == b.kind:
		return strings.Compare(a.key, b.key)
	case a.name == b.name:
		return int(a.kind) - int(b.kind)
	case a.name == origin:
		return -1
	case b.name == origin:
		return 1
	default:
		return strings.Compare(a.name, b.name)
	}
}

func text(fleet *check.Fleet, live []*check.Server, lines []line) string {
	slices.SortFunc(lines, func(a, b line) int { return compareLines(a, b, fleet.Origin) })

	var out strings.Builder

	fmt.Fprintf(&out, "$ORIGIN %s\n", fleet.Origin)

	if len(live) > 0 && live[0].SOA != nil {
		soa := dns.Copy(live[0].SOA)
		soa.Header().Name = fleet.Origin
		out.WriteString(soa.String() + "\n")
	}

	for _, each := range lines {
		out.WriteString(each.text + "\n")
	}

	return out.String()
}

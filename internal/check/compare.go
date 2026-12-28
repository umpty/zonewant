package check

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/discover"
	"github.com/umpty/zonewant/internal/rdata"
	"github.com/umpty/zonewant/internal/rules"
	"github.com/umpty/zonewant/internal/zonefile"
)

// Verdict is the outcome of a check.
type Verdict string

// The verdicts.
const (
	Equal      Verdict = "equal"
	Different  Verdict = "different"
	NotChecked Verdict = "not checked"
)

// Kind tells what is wrong with a record.
type Kind string

// The kinds of findings.
const (
	Missing    Kind = "missing"
	Extra      Kind = "extra"
	Replaced   Kind = "different"
	Delegation Kind = "delegation"
	NotServing Kind = "lame"
)

// Shown is a value with the type it belongs to.
type Shown struct {
	Type  uint16
	Value rdata.Value
}

// Finding is one thing that differs from the file, for the servers named.
type Finding struct {
	Kind    Kind
	Name    string
	Type    uint16
	Servers []string
	// All is true when every server that answered is in Servers.
	All     bool
	Missing []Shown
	Extra   []Shown
	Detail  string
}

// Skipped counts what the file holds and the check leaves out.
type Skipped struct {
	DNSSEC, SOA, Glue, Ignored int
}

// Result is everything that a check found.
type Result struct {
	Origin   string
	Fleet    *Fleet
	Findings []Finding
	// Wanted, AsWanted, Differing and Unchecked count the records of the file.
	Wanted, AsWanted, Differing, Unknown int
	Gaps                                 []string
	Warnings                             []string
	Notes                                []string
	Skipped                              Skipped
	Verdict                              Verdict
}

type wantSet struct {
	name   string
	kind   uint16
	values map[string]rdata.Value
	exists bool
}

// Questions lists what has to be asked for the zone: every type that the file
// holds at a name, and the common types that it does not hold.
func Questions(zone *zonefile.Zone, set *rules.Set) []Question {
	held := map[string]map[uint16]bool{}

	for _, record := range zone.Records {
		if held[record.Name] == nil {
			held[record.Name] = map[uint16]bool{}
		}

		if !set.Ignored(record.Name, record.Type) {
			held[record.Name][record.Type] = true
		}
	}

	var questions []Question

	for name, types := range held {
		for _, kind := range typesAt(name, zone.Origin, types, set) {
			questions = append(questions, Question{Name: name, Type: kind})
		}
	}

	slices.SortFunc(questions, compareQuestions)

	return questions
}

func typesAt(name, origin string, held map[uint16]bool, set *rules.Set) []uint16 {
	asked := maps.Clone(held)

	if name == origin || !held[dns.TypeNS] {
		for _, kind := range ProbeTypes(name) {
			if !set.Ignored(name, kind) {
				asked[kind] = true
			}
		}
	}

	return slices.Collect(maps.Keys(asked))
}

func compareQuestions(a, b Question) int {
	if byName := strings.Compare(a.Name, b.Name); byName != 0 {
		return byName
	}

	return int(a.Type) - int(b.Type)
}

// ProbeTypes returns the types that are asked at a name besides those of the
// file.
func ProbeTypes(name string) []uint16 {
	types := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeTXT, dns.TypeCAA, dns.TypeHTTPS}

	if strings.HasPrefix(name, "_") {
		types = append(types, dns.TypeSRV, dns.TypeTLSA)
	}

	return types
}

// Compare sets what the servers said against the file.
func Compare(fleet *Fleet, answers map[*Server]map[Question]*Answer, zone *zonefile.Zone, set *rules.Set) *Result {
	result := &Result{
		Origin: fleet.Origin,
		Fleet:  fleet,
		Skipped: Skipped{
			DNSSEC: zone.DNSSEC, SOA: zone.SOA, Glue: zone.Glue,
		},
		Warnings: slices.Clone(zone.Warnings),
	}

	result.serverProblems()

	if fleet.Intercepted {
		result.Verdict = NotChecked

		return result
	}

	wants := wanted(zone, set, &result.Skipped)
	live := fleet.Live()

	for _, want := range wants {
		result.record(want, live, answers)
	}

	for _, question := range probedOnly(answers, wants) {
		result.extra(question, live, answers)
	}

	result.delegation(live)
	result.serials(live)

	if result.Wanted == 0 && len(wants) == 0 {
		result.Gaps = append(result.Gaps, "the file holds no record to compare")
	}

	if fleet.Family != discover.Both {
		result.Notes = append(result.Notes, "only "+familyName(fleet.Family)+" addresses were asked")
	}

	result.finish()

	return result
}

func wanted(zone *zonefile.Zone, set *rules.Set, skipped *Skipped) []*wantSet {
	index := map[Question]*wantSet{}

	var order []*wantSet

	for _, record := range zone.Records {
		if set.Ignored(record.Name, record.Type) {
			skipped.Ignored++

			continue
		}

		question := Question{Name: record.Name, Type: record.Type}

		entry := index[question]
		if entry == nil {
			entry = &wantSet{name: record.Name, kind: record.Type, values: map[string]rdata.Value{}, exists: set.Exists(record.Name, record.Type)}
			index[question] = entry
			order = append(order, entry)
		}

		entry.values[record.Value.Key] = record.Value
	}

	return order
}

func probedOnly(answers map[*Server]map[Question]*Answer, wants []*wantSet) []Question {
	known := map[Question]bool{}
	for _, want := range wants {
		known[Question{Name: want.name, Type: want.kind}] = true
	}

	seen := map[Question]bool{}

	var out []Question

	for _, byQuestion := range answers {
		for question := range byQuestion {
			if !known[question] && !seen[question] {
				seen[question] = true
				out = append(out, question)
			}
		}
	}

	slices.SortFunc(out, compareQuestions)

	return out
}

func signature(missing, extra []rdata.Value) string {
	var out strings.Builder

	for _, value := range missing {
		out.WriteString("-" + value.Key + "\n")
	}

	for _, value := range extra {
		out.WriteString("+" + value.Key + "\n")
	}

	return out.String()
}

func (result *Result) record(want *wantSet, live []*Server, answers map[*Server]map[Question]*Answer) {
	question := Question{Name: want.name, Type: want.kind}
	groups := map[string]*Finding{}
	unchecked := !result.Fleet.Complete() || len(live) == 0

	for _, server := range live {
		answer := answers[server][question]
		if answer == nil || answer.Problem != "" {
			unchecked = true

			continue
		}

		missing, extra := difference(want, answer)
		if len(missing) == 0 && len(extra) == 0 {
			continue
		}

		key := signature(missing, extra)
		if answer.NoName {
			key += "nx"
		}

		finding := groups[key]
		if finding == nil {
			finding = newFinding(want.name, want.kind, missing, extra)
			if answer.NoName {
				finding.Detail = "the name does not exist"
			}

			groups[key] = finding
		}

		finding.Servers = append(finding.Servers, server.Label)
	}

	result.tally(want, groups, unchecked)
	result.keep(groups, len(live))
}

func (result *Result) tally(want *wantSet, groups map[string]*Finding, unchecked bool) {
	missing := map[string]bool{}

	for _, finding := range groups {
		for _, value := range finding.Missing {
			missing[value.Value.Key] = true
		}
	}

	keys := slices.Collect(maps.Keys(want.values))
	if want.exists {
		keys = keys[:1]
		missing = map[string]bool{keys[0]: len(groups) > 0}
	}

	for _, key := range keys {
		result.Wanted++

		switch {
		case missing[key]:
			result.Differing++
		case unchecked:
			result.Unknown++
		default:
			result.AsWanted++
		}
	}
}

func difference(want *wantSet, answer *Answer) (missing, extra []rdata.Value) {
	if want.exists {
		if len(answer.Items) == 0 {
			return []rdata.Value{{Key: "any", Text: "any " + dns.TypeToString[want.kind] + " record"}}, nil
		}

		return nil, nil
	}

	for key, value := range want.values {
		if _, ok := answer.Items[key]; !ok {
			missing = append(missing, value)
		}
	}

	for key, item := range answer.Items {
		if _, ok := want.values[key]; !ok {
			extra = append(extra, item.Value)
		}
	}

	byKey := func(a, b rdata.Value) int { return strings.Compare(a.Key, b.Key) }
	slices.SortFunc(missing, byKey)
	slices.SortFunc(extra, byKey)

	return missing, extra
}

func newFinding(name string, kind uint16, missing, extra []rdata.Value) *Finding {
	finding := &Finding{Name: name, Type: kind}

	for _, value := range missing {
		finding.Missing = append(finding.Missing, Shown{Type: kind, Value: value})
	}

	for _, value := range extra {
		finding.Extra = append(finding.Extra, Shown{Type: kind, Value: value})
	}

	switch {
	case len(missing) > 0 && len(extra) > 0:
		finding.Kind = Replaced
	case len(missing) > 0:
		finding.Kind = Missing
	default:
		finding.Kind = Extra
	}

	return finding
}

func (result *Result) keep(groups map[string]*Finding, live int) {
	keys := slices.Sorted(maps.Keys(groups))

	for _, key := range keys {
		finding := groups[key]
		finding.All = len(finding.Servers) == live
		result.Findings = append(result.Findings, *finding)
	}
}

func (result *Result) extra(question Question, live []*Server, answers map[*Server]map[Question]*Answer) {
	want := &wantSet{name: question.Name, kind: question.Type, values: map[string]rdata.Value{}}
	groups := map[string]*Finding{}

	for _, server := range live {
		answer := answers[server][question]
		if answer == nil || answer.Problem != "" {
			continue
		}

		_, extra := difference(want, answer)
		if len(extra) == 0 {
			continue
		}

		key := signature(nil, extra)

		finding := groups[key]
		if finding == nil {
			finding = newFinding(question.Name, question.Type, nil, extra)
			groups[key] = finding
		}

		finding.Servers = append(finding.Servers, server.Label)
	}

	result.keep(groups, len(live))
}

func (result *Result) delegation(live []*Server) {
	delegation := result.Fleet.Delegation
	if !delegation.Known || len(live) == 0 {
		return
	}

	parent := make([]string, 0, len(delegation.Hosts))
	for _, host := range delegation.Hosts {
		parent = append(parent, host.Name)
	}

	slices.Sort(parent)

	groups := map[string]*Finding{}

	for _, server := range live {
		if slices.Equal(server.NS, parent) {
			continue
		}

		key := strings.Join(server.NS, " ")

		finding := groups[key]
		if finding == nil {
			finding = &Finding{Kind: Delegation, Name: result.Origin, Type: dns.TypeNS, Detail: "the parent zone " + strings.TrimSuffix(delegation.Parent, ".") + " names " + strings.Join(trimmed(parent), ", ")}
			finding.Extra = names(server.NS)
			groups[key] = finding
		}

		finding.Servers = append(finding.Servers, server.Label)
	}

	result.keep(groups, len(live))
}

func trimmed(names []string) []string {
	out := make([]string, len(names))
	for index, name := range names {
		out[index] = strings.TrimSuffix(name, ".")
	}

	return out
}

func names(list []string) []Shown {
	out := make([]Shown, len(list))
	for index, name := range list {
		out[index] = Shown{Type: dns.TypeNS, Value: rdata.Value{Key: name, Text: strings.TrimSuffix(name, ".")}}
	}

	return out
}

func (result *Result) serverProblems() {
	for _, server := range result.Fleet.Servers {
		switch server.Status {
		case Lame:
			result.Findings = append(result.Findings, Finding{
				Kind: NotServing, Name: result.Origin, Type: dns.TypeNS, Servers: []string{server.Label}, Detail: server.Reason,
			})
		case Answered:
			if missed, asked, reason := server.Missed(); missed > 0 {
				result.Gaps = append(result.Gaps, fmt.Sprintf("%s: %d of %d questions got no usable reply, the first: %s", server.Label, missed, asked, reason))
			}
		case NoAnswer, NotAuthoritative, Failed:
			result.Gaps = append(result.Gaps, server.Label+": "+server.Reason)
		}
	}

	result.Gaps = append(result.Gaps, result.Fleet.Unreached...)
}

func (result *Result) serials(live []*Server) {
	var parts []string

	same := true

	for _, server := range live {
		if server.HasSerial {
			parts = append(parts, fmt.Sprintf("%s %d", server.Label, server.Serial))
			same = same && server.Serial == live[0].Serial
		}
	}

	if !same {
		result.Notes = append(result.Notes, "the serial of the zone differs: "+strings.Join(parts, ", "))
	}
}

func (result *Result) finish() {
	slices.SortStableFunc(result.Findings, func(a, b Finding) int {
		if a.Name != b.Name {
			return compareNames(a.Name, b.Name, result.Origin)
		}

		if a.Type != b.Type {
			return int(a.Type) - int(b.Type)
		}

		return strings.Compare(string(a.Kind), string(b.Kind))
	})

	switch {
	case len(result.Findings) > 0:
		result.Verdict = Different
	case len(result.Gaps) > 0 || len(result.Fleet.Live()) == 0:
		result.Verdict = NotChecked
	default:
		result.Verdict = Equal
	}
}

func compareNames(a, b, origin string) int {
	switch {
	case a == origin:
		return -1
	case b == origin:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func familyName(family discover.Family) string {
	if family == discover.IPv6 {
		return "IPv6"
	}

	return "IPv4"
}

package check

import (
	"fmt"
	"maps"
	"net/netip"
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
	Glue       Kind = "glue"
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
	// OnReached counts the records that are as they should be on every server
	// that answered, whether or not every server of the zone answered.
	OnReached int
	// NotAsked says what the check did not ask.
	NotAsked []string
	// Questions is the number of questions that each server was asked.
	Questions int
	Gaps      []string
	Warnings  []string
	Notes     []string
	Skipped   Skipped
	Verdict   Verdict
}

const anyKey = "any"

// lookState says what was seen when the servers were asked about one record.
type lookState struct {
	// unchecked is set when a server of the zone was not heard, problem when
	// a server that answered gave no usable reply.
	unchecked, problem bool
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

	for _, target := range set.Any() {
		if !set.Ignored(target.Name, target.Type) {
			questions = append(questions, Question{Name: target.Name, Type: target.Type})
		}
	}

	for name, types := range held {
		for _, kind := range typesAt(name, zone.Origin, types, set) {
			questions = append(questions, Question{Name: name, Type: kind})
		}
	}

	slices.SortFunc(questions, compareQuestions)

	return slices.Compact(questions)
}

func typesAt(name, origin string, held map[uint16]bool, set *rules.Set) []uint16 {
	asked := maps.Clone(held)

	var more []uint16

	switch {
	case name == origin:
		more = append(ProbeTypes(name), dns.TypeNS)
	case held[dns.TypeNS]:
		more = []uint16{dns.TypeNS, dns.TypeDS}
	default:
		more = ProbeTypes(name)
	}

	for _, kind := range more {
		if !set.Ignored(name, kind) {
			asked[kind] = true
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

// ProbeTypes returns the types that are asked at every name of the file,
// besides those that the file holds there.
func ProbeTypes(_ string) []uint16 {
	return []uint16{
		dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeTXT, dns.TypeSRV, dns.TypeCAA, dns.TypeSSHFP,
		dns.TypeNAPTR, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeTLSA, dns.TypeDNAME, dns.TypePTR, dns.TypeLOC, dns.TypeURI,
	}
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

	fileTypes := typesWanted(zone, set)
	result.serverProblems(answers, fileTypes)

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
	result.glue()
	result.serials(live)
	result.notAsked(answers, zone, set)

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

	for _, target := range set.Any() {
		question := Question{Name: target.Name, Type: target.Type}
		if index[question] != nil || set.Ignored(target.Name, target.Type) {
			continue
		}

		entry := &wantSet{name: target.Name, kind: target.Type, values: map[string]rdata.Value{}, exists: true}
		index[question] = entry
		order = append(order, entry)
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
	look := lookState{unchecked: unchecked, problem: len(live) == 0}

	for _, server := range live {
		answer := answers[server][question]
		if answer == nil || answer.Problem != "" {
			look.unchecked, look.problem = true, true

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

	result.tally(want, groups, look)
	result.keep(groups, len(live))
}

func (result *Result) tally(want *wantSet, groups map[string]*Finding, look lookState) {
	missing := map[string]bool{}

	for _, finding := range groups {
		for _, value := range finding.Missing {
			missing[value.Value.Key] = true
		}
	}

	keys := slices.Collect(maps.Keys(want.values))
	if want.exists {
		keys = []string{anyKey}
		missing = map[string]bool{anyKey: len(groups) > 0}
	}

	for _, key := range keys {
		result.Wanted++

		switch {
		case missing[key]:
			result.Differing++
		case look.unchecked:
			result.Unknown++

			if !look.problem {
				result.OnReached++
			}
		default:
			result.AsWanted++
			result.OnReached++
		}
	}
}

func difference(want *wantSet, answer *Answer) (missing, extra []rdata.Value) {
	if want.exists {
		if len(answer.Items) == 0 {
			return []rdata.Value{{Key: anyKey, Text: "any " + dns.TypeToString[want.kind] + " record"}}, nil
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

func (result *Result) serverProblems(answers map[*Server]map[Question]*Answer, fileTypes map[uint16]bool) {
	for _, server := range result.Fleet.Servers {
		switch server.Status {
		case Lame:
			result.Findings = append(result.Findings, Finding{
				Kind: NotServing, Name: result.Origin, Type: dns.TypeNS, Servers: []string{server.Label}, Detail: server.Reason,
			})
		case Answered:
			result.answerProblems(server, answers, fileTypes)
		case NoAnswer, NotAuthoritative, Failed:
			result.Gaps = append(result.Gaps, server.Label+": "+server.Reason)
		}
	}

	result.Gaps = append(result.Gaps, result.Fleet.Unreached...)
}

// tolerated tells whether a server may be left out of the result for a type: it
// is an unusual type that the file does not hold, the server gave no usable
// answer for it at any name, and no other server has such a record at a name
// where this one failed.
func tolerated(server *Server, kind uint16, fileTypes map[uint16]bool, answers map[*Server]map[Question]*Answer) bool {
	if !Unusual(kind) || fileTypes[kind] {
		return false
	}

	asked := false

	for question, answer := range answers[server] {
		if question.Type != kind {
			continue
		}

		asked = true

		if answer.Problem == "" || answer.Status == NotAuthoritative || othersHave(server, question, answers) {
			return false
		}
	}

	return asked
}

// othersHave tells whether another server gave a record for the question.
func othersHave(server *Server, question Question, answers map[*Server]map[Question]*Answer) bool {
	for other, byQuestion := range answers {
		if other != server && byQuestion[question] != nil && len(byQuestion[question].Items) > 0 {
			return true
		}
	}

	return false
}

// answerProblems names what a server that answered did not answer: the types
// that it leaves out are one line, the rest decides the result.
func (result *Result) answerProblems(server *Server, answers map[*Server]map[Question]*Answer, fileTypes map[uint16]bool) {
	questions := slices.SortedFunc(maps.Keys(answers[server]), compareQuestions)
	leftOut := map[uint16]string{}
	missed := 0
	first := ""

	for _, question := range questions {
		answer := answers[server][question]
		if answer.Problem == "" {
			continue
		}

		if tolerated(server, question.Type, fileTypes, answers) {
			if _, ok := leftOut[question.Type]; !ok {
				leftOut[question.Type] = answer.Problem
			}

			continue
		}

		missed++

		if first == "" {
			first = dns.TypeToString[question.Type] + " at " + strings.TrimSuffix(question.Name, "."+result.Origin) + ": " + answer.Problem
		}
	}

	if missed > 0 {
		result.Gaps = append(result.Gaps, fmt.Sprintf("%s: %d of %d questions got no usable reply, the first: %s", server.Label, missed, len(questions), first))
	}

	if len(leftOut) > 0 {
		kinds := slices.Sorted(maps.Keys(leftOut))
		names := make([]string, len(kinds))

		for index, kind := range kinds {
			names[index] = dns.TypeToString[kind]
		}

		note := fmt.Sprintf("%s: not answered by this server: %s (the first reason: %s)", server.Label, strings.Join(names, ", "), leftOut[kinds[0]])
		if len(server.GivenUp()) > 0 {
			note += "; the types that it gave no answer for at the first names, or took too long to refuse, were not asked at the other names"
		}

		result.Notes = append(result.Notes, note)
	}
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
	case len(result.Gaps) > 0 || result.Unknown > 0 || len(result.Fleet.Live()) == 0:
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

func (result *Result) glue() {
	for _, each := range result.Fleet.Glue {
		result.Findings = append(result.Findings, Finding{
			Kind: Glue, Name: each.Host, Type: dns.TypeA,
			Detail: "the parent gives " + addrList(each.Glue) + " for it, the zone gives " + addrList(each.Zone),
		})
	}
}

func addrList(addrs []netip.Addr) string {
	if len(addrs) == 0 {
		return "no address"
	}

	parts := make([]string, len(addrs))
	for index, addr := range addrs {
		parts[index] = addr.String()
	}

	return strings.Join(parts, ", ")
}

// notAsked says what the check leaves alone, so that no line of the output
// suggests more than was looked at.
func (result *Result) notAsked(answers map[*Server]map[Question]*Answer, zone *zonefile.Zone, set *rules.Set) {
	fleet := result.Fleet

	asked := map[uint16]bool{}

	for _, byQuestion := range answers {
		for question := range byQuestion {
			asked[question.Type] = true
		}
	}

	kinds := slices.Sorted(maps.Keys(asked))
	names := make([]string, 0, len(kinds))

	for _, kind := range kinds {
		names = append(names, dns.TypeToString[kind])
	}

	result.NotAsked = append(result.NotAsked,
		"names that are not in the file",
		"at a name of the file, any type but "+strings.Join(names, ", ")+" and what the file holds",
		"at a delegation, any type but NS and DS",
	)

	if left := leftOut(zone, set); len(left) > 0 {
		result.NotAsked = append(result.NotAsked, fmt.Sprintf("%d questions that the rules left out: %s", len(left), listQuestions(left, zone.Origin)))
	}

	if fleet.Explicit {
		result.NotAsked = append(result.NotAsked, "the name servers of the zone, only the servers that were named")
	}

	if !fleet.Explicit && !fleet.Delegation.Known {
		result.Notes = append(result.Notes, "the parent's list of name servers could not be seen: the servers that were asked hold the parent zone as well, so what the parent says is unknown")
	}

	if fleet.Family != discover.Both {
		result.NotAsked = append(result.NotAsked, "the addresses of the other family of addresses, "+familyName(fleet.Family)+" only")
	}
}

// leftOut returns the questions that the rules removed.
func leftOut(zone *zonefile.Zone, set *rules.Set) []Question {
	asked := Questions(zone, set)

	var left []Question

	for _, question := range Questions(zone, rules.New(zone.Origin)) {
		if _, found := slices.BinarySearchFunc(asked, question, compareQuestions); !found {
			left = append(left, question)
		}
	}

	for _, target := range set.Any() {
		question := Question{Name: target.Name, Type: target.Type}
		if _, found := slices.BinarySearchFunc(asked, question, compareQuestions); !found && !slices.Contains(left, question) {
			left = append(left, question)
		}
	}

	return left
}

func listQuestions(questions []Question, origin string) string {
	const shown = 6

	parts := make([]string, 0, shown)

	for _, question := range questions[:min(shown, len(questions))] {
		name := "@"
		if question.Name != origin {
			name = strings.TrimSuffix(question.Name, "."+origin)
		}

		parts = append(parts, dns.TypeToString[question.Type]+" at "+name)
	}

	text := strings.Join(parts, ", ")
	if len(questions) > shown {
		text += fmt.Sprintf(", and %d more", len(questions)-shown)
	}

	return text
}

// typesWanted returns the types that the file holds or that a rule asks for.
func typesWanted(zone *zonefile.Zone, set *rules.Set) map[uint16]bool {
	types := map[uint16]bool{}

	for _, record := range zone.Records {
		types[record.Type] = true
	}

	for _, target := range set.Any() {
		types[target.Type] = true
	}

	return types
}

// Package importer writes a zone file from what the name servers answer for a
// list of names.
package importer

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/dnsname"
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
	// NoGlue names the name servers inside a delegation that no address is
	// known for: the file cannot be loaded without it.
	NoGlue []string
	// Wildcards names records that are the answer of a wildcard.
	Wildcards []string
}

// AskedTypes says in words which types are asked, for the output.
func AskedTypes() string {
	names := make([]string, 0, len(check.ProbeTypes("")))
	for _, kind := range check.ProbeTypes("") {
		names = append(names, dns.TypeToString[kind])
	}

	return strings.Join(names, ", ") + " at every name, NS at the top of the zone, NS and DS and the glue at a delegation"
}

// Delegations lists the questions that find out which names are delegated:
// the name servers at every name but the top.
func Delegations(origin string, names []string) []check.Question {
	var questions []check.Question

	for _, name := range names {
		if name != origin {
			questions = append(questions, check.Question{Name: name, Type: dns.TypeNS})
		}
	}

	return questions
}

// Found returns the names that a server of the zone gave name servers for.
func Found(fleet *check.Fleet, answers map[*check.Server]map[check.Question]*check.Answer, names []string) []string {
	var found []string

	for _, name := range names {
		if name == fleet.Origin {
			continue
		}

		for _, server := range fleet.Live() {
			if answer := answers[server][check.Question{Name: name, Type: dns.TypeNS}]; answer != nil && answer.Problem == "" && len(answer.Items) > 0 {
				found = append(found, name)

				break
			}
		}
	}

	return found
}

// Questions lists what is asked for the names, once the delegations are
// known: every type that the tool knows at a name, the name servers at the top
// of the zone, and NS and DS at a delegation. A name below a delegation is not
// asked: the delegation gives its glue. The wildcard of the zone is asked
// too, to find names that only exist through it.
func Questions(origin string, names, delegated []string) []check.Question {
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
		switch {
		case name == origin:
			for _, kind := range check.ProbeTypes(name) {
				add(name, kind)
			}

			add(name, dns.TypeNS)
		case slices.Contains(delegated, name):
			add(name, dns.TypeNS)
			add(name, dns.TypeDS)
		case below(name, delegated):
		default:
			for _, kind := range check.ProbeTypes(name) {
				add(name, kind)
			}
		}
	}

	for _, kind := range check.ProbeTypes("*." + origin) {
		add("*."+origin, kind)
	}

	return questions
}

func below(name string, delegated []string) bool {
	return slices.ContainsFunc(delegated, func(cut string) bool { return name != cut && dns.IsSubDomain(cut, name) })
}

// targets returns the name servers of a delegation that lie in the zone: the
// zone file needs their addresses, wherever they are.
func targets(origin string, items []check.Item) []string {
	var found []string

	for _, item := range items {
		if ns, ok := item.RR.(*dns.NS); ok && dns.IsSubDomain(origin, dnsname.Canon(ns.Ns)) {
			found = append(found, dnsname.Canon(ns.Ns))
		}
	}

	slices.Sort(found)

	return slices.Compact(found)
}

// belowOther tells whether a name lies below a delegation other than its own:
// it can only be asked for there through the glue.
func belowOther(name, own string, delegated []string) bool {
	return slices.ContainsFunc(delegated, func(cut string) bool { return cut != own && dns.IsSubDomain(cut, name) })
}

// GlueQuestions lists the addresses to ask for: those of name servers of a
// delegation that lie in the zone, when the referral or the answer gave no
// address for them and they can be asked for.
func GlueQuestions(fleet *check.Fleet, answers map[*check.Server]map[check.Question]*check.Answer, delegated []string) []check.Question {
	var questions []check.Question

	for _, cut := range delegated {
		for _, server := range fleet.Live() {
			answer := answers[server][check.Question{Name: cut, Type: dns.TypeNS}]
			if answer == nil {
				continue
			}

			items := make([]check.Item, 0, len(answer.Items))
			for _, item := range answer.Items {
				items = append(items, item)
			}

			for _, target := range targets(fleet.Origin, items) {
				if !hasGlue(answer.Glue, target) && !belowOther(target, cut, delegated) {
					questions = append(questions,
						check.Question{Name: target, Type: dns.TypeA}, check.Question{Name: target, Type: dns.TypeAAAA})
				}
			}
		}
	}

	slices.SortFunc(questions, func(a, b check.Question) int {
		if byName := strings.Compare(a.Name, b.Name); byName != 0 {
			return byName
		}

		return int(a.Type) - int(b.Type)
	})

	return slices.Compact(questions)
}

func hasGlue(glue map[string]check.Item, target string) bool {
	for _, item := range glue {
		if dnsname.Canon(item.RR.Header().Name) == target {
			return true
		}
	}

	return false
}

// addresses is the one place that writes the addresses of the name servers of
// a delegation that lie in the zone, inside the delegation or outside it. Each
// address goes through settle: it is written when the servers agree, and left
// out and named when they differ or one gave no usable reply. A name server
// that no address is known for is named too.
func (result *Result) addresses(fleet *check.Fleet, live []*check.Server, answers map[*check.Server]map[check.Question]*check.Answer, cut check.Question, items []check.Item) []line {
	var lines []line

	for _, target := range targets(fleet.Origin, items) {
		var found, trouble bool

		for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
			question := check.Question{Name: target, Type: kind}
			got, verdict := settle(live, answers, cut.Name, question)

			switch verdict {
			case stateSame:
				found = found || len(got) > 0
				lines = append(lines, linesOf(got)...)
			case stateDiffer:
				trouble = true

				result.differ("glue of " + label(cut, fleet.Origin))
			case stateGap:
				trouble = true

				result.Gaps = append(result.Gaps, label(question, fleet.Origin))
			}
		}

		if !found && !trouble {
			result.NoGlue = append(result.NoGlue, strings.TrimSuffix(target, "."))
		}
	}

	return lines
}

func (result *Result) differ(what string) {
	if !slices.Contains(result.Disagree, what) {
		result.Disagree = append(result.Disagree, what)
	}
}

// given collects what one server gave for an address: its answer for the name
// and the glue of every referral or answer of it that names it.
func given(server *check.Server, answers map[*check.Server]map[check.Question]*check.Answer, question check.Question) (items map[string]check.Item, broken bool) {
	items = map[string]check.Item{}

	if direct := answers[server][question]; direct != nil {
		if direct.Problem != "" && !direct.Referral {
			broken = true
		}

		maps.Copy(items, direct.Items)
	}

	maps.Copy(items, glueFor(answers[server], question))

	return items, broken && len(items) == 0
}

// glueFor returns the glue that the answers of a server give for an address.
func glueFor(answers map[check.Question]*check.Answer, question check.Question) map[string]check.Item {
	found := map[string]check.Item{}

	for asked, answer := range answers {
		if asked.Type != dns.TypeNS || answer == nil {
			continue
		}

		for key, item := range answer.Glue {
			if dnsname.Canon(item.RR.Header().Name) == question.Name && item.RR.Header().Rrtype == question.Type {
				found[key] = item
			}
		}
	}

	return found
}

// settle decides one address of a name server of the delegation at cut. Inside
// the delegation every server must give it. Outside, a server that gave none
// does not count, but a server that gave no usable reply does.
func settle(live []*check.Server, answers map[*check.Server]map[check.Question]*check.Answer, cut string, question check.Question) ([]check.Item, state) {
	inside := dns.IsSubDomain(cut, question.Name)

	var first map[string]check.Item

	for _, server := range live {
		items, broken := given(server, answers, question)

		switch {
		case broken:
			return nil, stateGap
		case len(items) == 0 && !inside:
			continue
		case first == nil:
			first = items
		case !sameGlue(first, items):
			return nil, stateDiffer
		}
	}

	out := make([]check.Item, 0, len(first))
	for _, item := range first {
		out = append(out, item)
	}

	return out, stateSame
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

			target := dnsname.Canon(ns.Ns)
			if dns.IsSubDomain(fleet.Origin, target) && !slices.Contains(names, target) && !slices.Contains(more, target) {
				more = append(more, target)
			}
		}
	}

	slices.Sort(more)

	return more
}

// Build writes the zone file of the records that every server agrees on.
func Build(fleet *check.Fleet, answers map[*check.Server]map[check.Question]*check.Answer, names, delegated []string) *Result {
	result := &Result{}
	live := fleet.Live()

	var lines []line

	listed := slices.Contains(names, "*."+fleet.Origin)

	for _, question := range Questions(fleet.Origin, names, delegated) {
		if question.Name == "*."+fleet.Origin && !listed {
			continue
		}

		items, verdict := agree(live, answers, question)

		switch verdict {
		case stateGap:
			result.Gaps = append(result.Gaps, label(question, fleet.Origin))
		case stateDiffer:
			result.Disagree = append(result.Disagree, label(question, fleet.Origin))
		case stateSame:
			lines = append(lines, result.keep(fleet, live, answers, question, items)...)
		}
	}

	lines = slices.CompactFunc(sortLines(lines, fleet.Origin), func(a, b line) bool { return a.name == b.name && a.kind == b.kind && a.key == b.key })
	result.Records = len(lines)
	result.Text = text(fleet, live, lines)

	return result
}

// keep takes the records that every server gave, and the glue, and notes the
// glue that differs and the records that a wildcard gives.
func (result *Result) keep(fleet *check.Fleet, live []*check.Server, answers map[*check.Server]map[check.Question]*check.Answer, question check.Question, items []check.Item) []line {
	lines := linesOf(items)

	if question.Type == dns.TypeNS && question.Name != fleet.Origin {
		lines = append(lines, result.addresses(fleet, live, answers, question, items)...)
	}

	if wildcard(fleet, live, answers, question, items) {
		result.Wildcards = append(result.Wildcards, label(question, fleet.Origin))
	}

	return lines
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

func sameGlue(a, b map[string]check.Item) bool {
	if len(a) != len(b) {
		return false
	}

	for key := range a {
		if _, ok := b[key]; !ok {
			return false
		}
	}

	return true
}

func linesOf(items []check.Item) []line {
	out := make([]line, 0, len(items))

	for _, item := range items {
		record := dns.Copy(item.RR)
		record.Header().Name = dnsname.Canon(record.Header().Name)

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

func sortLines(lines []line, origin string) []line {
	slices.SortFunc(lines, func(a, b line) int {
		if byName := compareLines(a, b, origin); byName != 0 {
			return byName
		}

		return strings.Compare(a.text, b.text)
	})

	return lines
}

func text(fleet *check.Fleet, live []*check.Server, lines []line) string {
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

package render

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/umpty/zonewant/internal/check"
)

const (
	extrasLine = "Records that are not in the file can only be found by name."
	maxNameCol = 40
)

// Options changes what is shown.
type Options struct {
	// ShowTXT shows TXT values in full.
	ShowTXT bool
	// Quiet leaves out the lines that only say what was asked.
	Quiet bool
}

// Text writes the result for people.
func Text(output io.Writer, result *check.Result, options Options) error {
	out := &printer{out: bufio.NewWriter(output)}
	line := out.linef

	if result.Fleet.Intercepted {
		line("No verdict: %s.", Safe(result.Fleet.InterceptedBy))
		for _, gap := range result.Gaps {
			line("not checked: %s", Safe(gap))
		}

		line("Nothing was compared. Run it from a network that lets DNS through to the name servers, and ask authoritative servers only.")
		line("%s", extrasLine)

		return out.finish()
	}

	if !options.Quiet {
		line("%s", asked(result))
	}

	for _, warning := range result.Warnings {
		line("warning: %s", Safe(warning))
	}

	table(out, result, options)

	for _, gap := range result.Gaps {
		line("not checked: %s", Safe(gap))
	}

	for _, note := range result.Notes {
		line("note: %s", Safe(note))
	}

	summary(line, result, options)

	return out.finish()
}

type printer struct {
	out *bufio.Writer
	err error
}

func (p *printer) linef(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.out, format+"\n", args...)
	}
}

func (p *printer) finish() error {
	if err := errors.Join(p.err, p.out.Flush()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}

	return nil
}

func asked(result *check.Result) string {
	labels := make([]string, 0, len(result.Fleet.Servers))
	for _, server := range result.Fleet.Servers {
		labels = append(labels, Safe(server.Label))
	}

	zone := Safe(strings.TrimSuffix(result.Origin, "."))
	if result.Fleet.Explicit {
		return fmt.Sprintf("%s: asked the %d servers that were named, the name servers of the zone were not looked up: %s", zone, len(labels), strings.Join(labels, ", "))
	}

	return fmt.Sprintf("%s: found %s: %s", zone, nameServers(result.Fleet.Servers), strings.Join(labels, ", "))
}

func table(out *printer, result *check.Result, options Options) {
	nameWidth, typeWidth := 1, 1

	for index := range result.Findings {
		finding := &result.Findings[index]
		nameWidth = max(nameWidth, min(len(Name(finding.Name, result.Origin)), maxNameCol))
		typeWidth = max(typeWidth, len(TypeName(finding.Type)))
	}

	for index := range result.Findings {
		finding := &result.Findings[index]
		out.linef("%-*s  %-*s  %s", nameWidth, Name(finding.Name, result.Origin), typeWidth, TypeName(finding.Type), describe(finding, result, options))
	}
}

func describe(finding *check.Finding, result *check.Result, options Options) string {
	var text string

	switch finding.Kind {
	case check.Missing:
		text = "missing " + values(finding.Missing, options)
	case check.Extra:
		text = "extra " + values(finding.Extra, options) + " (not in file)"
	case check.Replaced:
		text = "have " + values(finding.Extra, options) + "   want " + values(finding.Missing, options)
	case check.Delegation:
		return Safe(strings.Join(finding.Servers, ", ")) + " names " + values(finding.Extra, options) + ", but " + Safe(finding.Detail)
	case check.Glue:
		return Safe(finding.Detail)
	case check.NotServing:
		return Safe(strings.Join(finding.Servers, ", ")) + " " + Safe(finding.Detail)
	}

	if finding.Detail != "" {
		text += " (" + Safe(finding.Detail) + ")"
	}

	return text + onServers(finding, result)
}

func onServers(finding *check.Finding, result *check.Result) string {
	if finding.All {
		return ""
	}

	labels := make([]string, len(finding.Servers))
	for index, label := range finding.Servers {
		labels[index] = Safe(label)
	}

	return fmt.Sprintf(" on %s (%d of %d servers)", strings.Join(labels, ", "), len(finding.Servers), len(result.Fleet.Live()))
}

func summary(line func(string, ...any), result *check.Result, options Options) {
	if !options.Quiet {
		counts := fmt.Sprintf("%d of %d records as they should be", result.AsWanted, result.Wanted)
		if result.Differing > 0 {
			counts += fmt.Sprintf(", %d differ", result.Differing)
		}

		if result.Unknown > 0 {
			counts += fmt.Sprintf(", %d not checked", result.Unknown)
		}

		line("%s. %s answered.", counts, nameServers(result.Fleet.Live()))

		if result.OnReached > result.AsWanted {
			line("%d of %d records as they should be on the name servers that answered.", result.OnReached, result.Wanted)
		}
	}

	if skipped := notCompared(result); skipped != "" {
		line("Not compared: %s.", skipped)
	}

	if len(result.NotAsked) > 0 {
		line("Not asked: %s.", Safe(strings.Join(result.NotAsked, "; ")))
	}

	line("%s", extrasLine)
}

func notCompared(result *check.Result) string {
	var parts []string

	if count := result.Skipped.DNSSEC; count > 0 {
		parts = append(parts, fmt.Sprintf("%d DNSSEC records", count))
	}

	if count := result.Skipped.Glue; count > 0 {
		parts = append(parts, fmt.Sprintf("%d records below a delegation", count))
	}

	if count := result.Skipped.Ignored; count > 0 {
		parts = append(parts, fmt.Sprintf("%d records left out by the rules", count))
	}

	if result.Skipped.SOA > 0 {
		parts = append(parts, "the SOA record")
	}

	parts = append(parts, "the TTL of every record")

	return strings.Join(parts, ", ")
}

// nameServers counts the name servers among the servers: the name servers,
// and the addresses when a name server has more than one.
func nameServers(servers []*check.Server) string {
	hosts := map[string]bool{}

	for _, server := range servers {
		if server.Host == "" {
			hosts[server.Addr.String()] = true
		} else {
			hosts[server.Host] = true
		}
	}

	noun := "name servers"
	if len(hosts) == 1 {
		noun = "name server"
	}

	text := fmt.Sprintf("%d %s", len(hosts), noun)
	if len(servers) != len(hosts) {
		text += fmt.Sprintf(" at %d addresses", len(servers))
	}

	return text
}

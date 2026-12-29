package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/umpty/zonewant/internal/check"
	"github.com/umpty/zonewant/internal/dnsname"
	"github.com/umpty/zonewant/internal/importer"
	"github.com/umpty/zonewant/internal/render"
	"github.com/umpty/zonewant/internal/zonefile"
)

const maxNames = 2000

var errName = errors.New("is not a name inside the zone")

func runImport(ctx context.Context, arguments []string, streams Streams) int {
	settings, positional, err := parse(commandImport, arguments)
	if err != nil {
		return refuse(streams, commandImport, err)
	}

	if len(positional) == 0 {
		return usageError(streams, "import takes a domain and the names to ask for")
	}

	origin, err := zonefile.Origin(nil, "", positional[0])
	if err != nil {
		return usageError(streams, err.Error())
	}

	names, err := importNames(settings, streams, origin, positional[1:])
	if err != nil {
		return fail(streams, err)
	}

	ctx, cancel := withLimit(ctx, settings)
	defer cancel()

	settings.announce = announce(streams, settings)

	config, err := base(settings)
	if err != nil {
		return fail(streams, err)
	}

	config.Origin = origin

	fleet, err := check.Gather(ctx, &config)
	if err != nil {
		return explain(streams, err)
	}

	if fleet.Intercepted {
		streams.sayf("zonewant: no verdict: %s", render.Safe(fleet.InterceptedBy))

		return ExitUnchecked
	}

	answers, names, delegated := askForImport(ctx, fleet, names)
	if err := ctx.Err(); err != nil {
		return explain(streams, err)
	}

	streams.sayf("asked: %s", importer.AskedTypes())

	return finishImport(streams, fleet, importer.Build(fleet, answers, names, delegated))
}

// askForImport finds the delegations first, then asks the other questions, and
// then the name servers of the zone that are inside it, because a zone file
// needs their addresses.
func askForImport(ctx context.Context, fleet *check.Fleet, names []string) (answers map[*check.Server]map[check.Question]*check.Answer, all, delegated []string) {
	answers = fleet.AskAll(ctx, importer.Delegations(fleet.Origin, names))
	delegated = importer.Found(fleet, answers, names)

	merge := func(more []string) {
		for server, found := range fleet.AskAll(ctx, importer.Questions(fleet.Origin, more, delegated)) {
			maps.Copy(answers[server], found)
		}
	}

	merge(names)

	if glue := importer.GlueQuestions(fleet, answers, delegated); len(glue) > 0 {
		for server, found := range fleet.AskAll(ctx, glue) {
			maps.Copy(answers[server], found)
		}
	}

	if more := importer.Followups(fleet, answers, names); len(more) > 0 {
		names = append(names, more...)

		merge(more)
	}

	return answers, names, delegated
}

func finishImport(streams Streams, fleet *check.Fleet, built *importer.Result) int {
	if _, err := io.WriteString(streams.Stdout, built.Text); err != nil {
		return fail(streams, err)
	}

	gaps := serverGaps(fleet)

	for _, item := range []struct {
		heading string
		names   []string
	}{
		{"not written, the name servers answer differently", built.Disagree},
		{"not written, no usable reply", built.Gaps},
		{"no address is known for a name server of a delegation that lies in the zone, so the file cannot be loaded", built.NoGlue},
		{"same as the wildcard, written anyway", built.Wildcards},
		{"not asked", gaps},
	} {
		if len(item.names) > 0 {
			streams.sayf("%s: %s", item.heading, render.Safe(strings.Join(item.names, ", ")))
		}
	}

	streams.sayf("%d records from %d name servers. Records under names that were not listed are not in the file.", built.Records, len(fleet.Live()))

	switch {
	case len(built.Disagree) > 0 || len(built.NoGlue) > 0:
		return ExitDifferent
	case len(built.Gaps) > 0 || len(gaps) > 0 || len(fleet.Live()) == 0:
		return ExitUnchecked
	default:
		return ExitEqual
	}
}

func serverGaps(fleet *check.Fleet) []string {
	gaps := slices.Clone(fleet.Unreached)

	for _, server := range fleet.Servers {
		switch server.Status {
		case check.Answered:
		case check.Lame:
			gaps = append(gaps, server.Label+" "+server.Reason)
		case check.NoAnswer, check.NotAuthoritative, check.Failed:
			gaps = append(gaps, server.Label+": "+server.Reason)
		}
	}

	return gaps
}

func importNames(settings *options, streams Streams, origin string, listed []string) ([]string, error) {
	texts := append([]string{"@"}, listed...)

	if settings.namesFile != "" {
		data, err := readLimited(streams.Stdin, settings.namesFile, maxRulesBytes)
		if err != nil {
			return nil, err
		}

		for text := range strings.SplitSeq(string(data), "\n") {
			if cut := strings.IndexAny(text, ";#"); cut >= 0 {
				text = text[:cut]
			}

			if text = strings.TrimSpace(text); text != "" {
				texts = append(texts, text)
			}
		}
	}

	if len(texts) > maxNames {
		return nil, fmt.Errorf("%w: more than %d names", zonefile.ErrTooLarge, maxNames)
	}

	seen := map[string]bool{}

	var names []string

	for _, text := range texts {
		name, err := absolute(origin, text)
		if err != nil {
			return nil, err
		}

		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}

	return names, nil
}

func absolute(origin, text string) (string, error) {
	name := text

	switch {
	case text == "@":
		name = origin
	case !strings.HasSuffix(text, "."):
		name = text + "." + origin
	}

	name = dnsname.Canon(name)
	if _, ok := dns.IsDomainName(name); !ok || !dns.IsSubDomain(origin, name) {
		return "", fmt.Errorf("%q %w %s", text, errName, origin)
	}

	return name, nil
}

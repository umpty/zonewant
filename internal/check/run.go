package check

import (
	"context"
	"fmt"

	"github.com/umpty/zonewant/internal/rules"
	"github.com/umpty/zonewant/internal/zonefile"
)

// Config says what to check.
type Config struct {
	Base

	Zone  *zonefile.Zone
	Rules *rules.Set
}

// Run finds the servers of the zone, asks them everything the file needs and
// compares.
func Run(ctx context.Context, config *Config) (*Result, error) {
	base := config.Base
	base.Origin = config.Zone.Origin

	fleet, err := Gather(ctx, &base)
	if err != nil {
		return nil, err
	}

	var (
		answers   map[*Server]map[Question]*Answer
		questions []Question
	)

	if !fleet.Intercepted {
		questions = Questions(config.Zone, config.Rules)
		fleet.SetOptional(optionalTypes(config, questions))
		answers = fleet.AskAll(ctx, questions)
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("stopped: %w", err)
		}
	}

	result := Compare(fleet, answers, config.Zone, config.Rules)
	result.Questions = len(questions)
	fleet.explainWildcards(ctx, result)

	return result, nil
}

// optionalTypes returns the types that are asked, and that neither the file
// nor a rule that asks for a record holds: a server that does not give them
// is named and does not decide the result.
func optionalTypes(config *Config, questions []Question) map[uint16]bool {
	wanted := map[uint16]bool{}

	for _, record := range config.Zone.Records {
		wanted[record.Type] = true
	}

	for _, target := range config.Rules.Any() {
		wanted[target.Type] = true
	}

	optional := map[uint16]bool{}

	for _, question := range questions {
		if !wanted[question.Type] {
			optional[question.Type] = true
		}
	}

	return optional
}

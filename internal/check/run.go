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

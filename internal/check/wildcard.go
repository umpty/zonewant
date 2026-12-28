package check

import (
	"context"
	"strings"

	"github.com/miekg/dns"
)

// explainWildcards says so when what a server gives for a name is the answer
// of a wildcard: the name itself may be missing from that server.
func (fleet *Fleet) explainWildcards(ctx context.Context, result *Result) {
	for index := range result.Findings {
		finding := &result.Findings[index]

		star, server := fleet.wildcardOf(finding)
		if server == nil {
			continue
		}

		answer := fleet.askOne(ctx, server, Question{Name: star, Type: finding.Type})
		if answer.Problem == "" && sameKeys(answer, finding) {
			finding.Detail = "the same as the wildcard " + strings.TrimSuffix(star, ".")
		}
	}
}

func (fleet *Fleet) wildcardOf(finding *Finding) (string, *Server) {
	if finding.Detail != "" || len(finding.Extra) == 0 || finding.Name == fleet.Origin ||
		finding.Kind == Delegation || len(finding.Servers) == 0 {
		return "", nil
	}

	_, parent, _ := strings.Cut(finding.Name, ".")
	if !dns.IsSubDomain(fleet.Origin, parent) {
		return "", nil
	}

	return "*." + parent, fleet.byLabel(finding.Servers[0])
}

func sameKeys(answer *Answer, finding *Finding) bool {
	if len(answer.Items) != len(finding.Extra) {
		return false
	}

	for _, shown := range finding.Extra {
		if _, ok := answer.Items[shown.Value.Key]; !ok {
			return false
		}
	}

	return true
}

func (fleet *Fleet) byLabel(label string) *Server {
	for _, server := range fleet.Servers {
		if server.Label == label {
			return server
		}
	}

	return nil
}

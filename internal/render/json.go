package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/umpty/zonewant/internal/check"
)

type jsonValue struct {
	Type string `json:"type"`
	Text string `json:"text"`
	ID   string `json:"id"`
}

type jsonFinding struct {
	Kind    string      `json:"kind"`
	Name    string      `json:"name"`
	Type    string      `json:"type"`
	Servers []string    `json:"servers"`
	All     bool        `json:"on_all_servers"`
	Missing []jsonValue `json:"missing"`
	Extra   []jsonValue `json:"extra"`
	Detail  string      `json:"detail"`
}

type jsonServer struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	Status   string `json:"status"`
	Reason   string `json:"reason"`
	InParent bool   `json:"in_parent"`
	InZone   bool   `json:"in_zone"`
	Serial   *int64 `json:"serial"`
}

type jsonRecords struct {
	Wanted    int `json:"wanted"`
	AsWanted  int `json:"as_wanted"`
	Differing int `json:"differing"`
	NotKnown  int `json:"not_checked"`
	OnReached int `json:"as_wanted_on_servers_reached"`
}

type jsonSkipped struct {
	DNSSEC  int  `json:"dnssec_records"`
	Glue    int  `json:"records_below_delegations"`
	Ignored int  `json:"ignored_by_rules"`
	SOA     bool `json:"soa"`
	TTL     bool `json:"ttl"`
}

type jsonResult struct {
	Zone        string        `json:"zone"`
	Result      string        `json:"result"`
	Intercepted string        `json:"intercepted"`
	Servers     []jsonServer  `json:"servers"`
	Findings    []jsonFinding `json:"findings"`
	Records     jsonRecords   `json:"records"`
	NotAsked    []string      `json:"not_asked"`
	ParentSeen  bool          `json:"parent_seen"`
	Questions   int           `json:"questions_per_server"`
	NotChecked  []string      `json:"not_checked"`
	Warnings    []string      `json:"warnings"`
	Notes       []string      `json:"notes"`
	NotCompared jsonSkipped   `json:"not_compared"`
	Extras      string        `json:"extra_records"`
	Looked      bool          `json:"name_servers_looked_up"`
}

// JSON writes the result for programs.
func JSON(output io.Writer, result *check.Result, options Options) error {
	document := jsonResult{
		Zone:        Safe(result.Origin),
		Result:      strings.ReplaceAll(string(result.Verdict), " ", "_"),
		Intercepted: Safe(result.Fleet.InterceptedBy),
		Servers:     []jsonServer{},
		Findings:    []jsonFinding{},
		Records:     jsonRecords{Wanted: result.Wanted, AsWanted: result.AsWanted, Differing: result.Differing, NotKnown: result.Unknown, OnReached: result.OnReached},
		NotAsked:    safeAll(result.NotAsked),
		ParentSeen:  result.Fleet.Delegation.Known,
		Questions:   result.Questions,
		NotChecked:  safeAll(result.Gaps),
		Warnings:    safeAll(result.Warnings),
		Notes:       safeAll(result.Notes),
		NotCompared: jsonSkipped{DNSSEC: result.Skipped.DNSSEC, Glue: result.Skipped.Glue, Ignored: result.Skipped.Ignored, SOA: result.Skipped.SOA > 0, TTL: true},
		Extras:      extrasLine,
		Looked:      !result.Fleet.Explicit,
	}

	for _, server := range result.Fleet.Servers {
		entry := jsonServer{
			Name: Safe(server.Label), Address: server.Addr.String(), Status: string(server.Status), Reason: Safe(server.Reason),
			InParent: server.InParent, InZone: server.InZone,
		}

		if server.HasSerial {
			serial := int64(server.Serial)
			entry.Serial = &serial
		}

		document.Servers = append(document.Servers, entry)
	}

	if !result.Fleet.Intercepted {
		for index := range result.Findings {
			finding := &result.Findings[index]
			document.Findings = append(document.Findings, jsonFinding{
				Kind: string(finding.Kind), Name: Safe(finding.Name), Type: TypeName(finding.Type), Servers: safeAll(finding.Servers),
				All: finding.All, Missing: jsonValues(finding.Missing, options), Extra: jsonValues(finding.Extra, options), Detail: Safe(finding.Detail),
			})
		}
	}

	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(document); err != nil {
		return fmt.Errorf("write output: %w", err)
	}

	return nil
}

func safeAll(list []string) []string {
	out := make([]string, len(list))
	for index, text := range list {
		out[index] = Safe(text)
	}

	return out
}

func jsonValues(list []check.Shown, options Options) []jsonValue {
	out := make([]jsonValue, len(list))
	for index, shown := range list {
		text, _ := Short(shown, options)
		out[index] = jsonValue{Type: TypeName(shown.Type), Text: text, ID: shown.Value.ID()}
	}

	return out
}

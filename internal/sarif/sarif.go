// Package sarif converts between SARIF 2.1.0 reports and the internal
// finding model. Only the subset of SARIF the stage-1 scanners emit is
// modelled; unknown fields are ignored on read and not produced on write.
package sarif

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

const version = "2.1.0"

type report struct {
	Version string `json:"version"`
	Schema  string `json:"$schema,omitempty"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool    tool     `json:"tool"`
	Results []result `json:"results"`
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Rules   []rule `json:"rules,omitempty"`
}

type rule struct {
	ID                   string                `json:"id"`
	ShortDescription     *text                 `json:"shortDescription,omitempty"`
	DefaultConfiguration *defaultConfiguration `json:"defaultConfiguration,omitempty"`
	Help                 *help                 `json:"help,omitempty"`
}

type help struct {
	Markdown string `json:"markdown,omitempty"`
}

type defaultConfiguration struct {
	Level string `json:"level,omitempty"`
}

type result struct {
	RuleID     string         `json:"ruleId,omitempty"`
	Level      string         `json:"level,omitempty"`
	Message    text           `json:"message"`
	Locations  []location     `json:"locations,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

type text struct {
	Text string `json:"text"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           *region          `json:"region,omitempty"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

type region struct {
	StartLine int      `json:"startLine,omitempty"`
	EndLine   int      `json:"endLine,omitempty"`
	Snippet   *snippet `json:"snippet,omitempty"`
}

type snippet struct {
	Text string `json:"text"`
}

// Parse reads a SARIF report and returns one finding per result.
// Findings carry no ID; callers assign fingerprints after dedup.
func Parse(data []byte) ([]finding.Finding, error) {
	var rep report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("sarif: parse: %w", err)
	}
	var out []finding.Finding
	for _, r := range rep.Runs {
		meta := ruleMeta(r.Tool.Driver.Rules)
		for _, res := range r.Results {
			out = append(out, toFinding(r.Tool.Driver.Name, res, meta))
		}
	}
	return out, nil
}

func toFinding(toolName string, res result, meta map[string]rule) finding.Finding {
	f := finding.Finding{
		Tool:     toolName,
		RuleID:   res.RuleID,
		Message:  res.Message.Text,
		Severity: severityOf(res, meta[res.RuleID].level()),
		Status:   finding.StatusRaw,
	}
	if m, ok := meta[res.RuleID]; ok && m.ShortDescription != nil {
		f.Title = m.ShortDescription.Text
	}
	for k, v := range res.Properties {
		if _, ok := consumedProps[k]; ok {
			continue
		}
		if s, ok := v.(string); ok {
			if f.Properties == nil {
				f.Properties = map[string]string{}
			}
			f.Properties[k] = s
		}
	}
	if fixed := fixedVersions(meta[res.RuleID], f.Message); fixed != "" {
		if f.Properties == nil {
			f.Properties = map[string]string{}
		}
		f.Properties["fixedVersions"] = fixed
	}
	if len(res.Locations) > 0 {
		pl := res.Locations[0].PhysicalLocation
		f.Location.Path = pl.ArtifactLocation.URI
		if pl.Region != nil {
			f.Location.StartLine = pl.Region.StartLine
			f.Location.EndLine = pl.Region.EndLine
			// the snippet is the flagged code itself; oracles anchor on
			// it instead of guessing at the message prose
			if pl.Region.Snippet != nil && strings.TrimSpace(pl.Region.Snippet.Text) != "" {
				if f.Properties == nil {
					f.Properties = map[string]string{}
				}
				f.Properties["snippet"] = pl.Region.Snippet.Text
			}
		}
	}
	return f
}

var osvPackageRe = regexp.MustCompile(`^Package '(.+)@[^@']+' is vulnerable`)

// fixedVersions reads the flagged package's fixed versions from the table
// osv-scanner puts in a rule's help; its result message does not carry them.
func fixedVersions(r rule, message string) string {
	m := osvPackageRe.FindStringSubmatch(message)
	if m == nil || r.Help == nil {
		return ""
	}
	_, table, ok := strings.Cut(r.Help.Markdown, "### Fixed Versions")
	if !ok {
		return ""
	}
	var out []string
	for _, line := range strings.Split(table, "\n") {
		// | vulnerability | package | fixed version |
		cells := strings.Split(line, "|")
		if len(cells) == 5 && strings.TrimSpace(cells[2]) == m[1] {
			out = append(out, strings.TrimSpace(cells[3]))
		}
	}
	return strings.Join(out, ",")
}

// consumedProps are properties read into structured fields; copying them
// through would let stale values shadow the real severity on write-back.
var consumedProps = map[string]struct{}{
	"severity":          {},
	"security-severity": {},
}

// severityOf prefers the scanner's own severity vocabulary, then the
// SARIF security-severity score, then the result level, then the rule's
// defaultConfiguration level. SARIF treats a missing level as "warning".
func severityOf(res result, ruleLevel string) finding.Severity {
	if s, ok := res.Properties["severity"].(string); ok {
		if sev := namedSeverity(s); sev != "" {
			return sev
		}
	}
	if s, ok := res.Properties["security-severity"].(string); ok {
		if sev := scoreSeverity(s); sev != "" {
			return sev
		}
	}
	level := res.Level
	if level == "" {
		level = ruleLevel
	}
	switch level {
	case "error":
		return finding.SeverityHigh
	case "warning":
		return finding.SeverityMedium
	case "note":
		return finding.SeverityLow
	case "none":
		return finding.SeverityInfo
	default:
		return finding.SeverityMedium
	}
}

func namedSeverity(s string) finding.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return finding.SeverityCritical
	case "high":
		return finding.SeverityHigh
	case "medium", "moderate":
		return finding.SeverityMedium
	case "low":
		return finding.SeverityLow
	case "info", "informational":
		return finding.SeverityInfo
	}
	return ""
}

// scoreSeverity maps a CVSS-style "security-severity" score (GitHub's
// code scanning convention) onto severity bands.
func scoreSeverity(s string) finding.Severity {
	score, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return ""
	}
	switch {
	case score >= 9.0:
		return finding.SeverityCritical
	case score >= 7.0:
		return finding.SeverityHigh
	case score >= 4.0:
		return finding.SeverityMedium
	case score > 0:
		return finding.SeverityLow
	}
	return finding.SeverityInfo
}

func ruleMeta(rules []rule) map[string]rule {
	meta := make(map[string]rule, len(rules))
	for _, r := range rules {
		meta[r.ID] = r
	}
	return meta
}

func (r rule) level() string {
	if r.DefaultConfiguration != nil {
		return r.DefaultConfiguration.Level
	}
	return ""
}

// Write renders findings as one SARIF report with a run per tool.
// The exact severity is kept in a properties.severity string so a
// parse/write round trip loses nothing; level is set for viewers that
// only understand SARIF levels.
func Write(findings []finding.Finding) ([]byte, error) {
	rep := report{
		Version: version,
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
	}
	runIdx := map[string]int{}
	ruleIdx := map[string]map[string]bool{}
	for _, f := range findings {
		i, ok := runIdx[f.Tool]
		if !ok {
			rep.Runs = append(rep.Runs, run{Tool: tool{Driver: driver{Name: f.Tool}}})
			i = len(rep.Runs) - 1
			runIdx[f.Tool] = i
			ruleIdx[f.Tool] = map[string]bool{}
		}
		drv := &rep.Runs[i].Tool.Driver
		if f.RuleID != "" && !ruleIdx[f.Tool][f.RuleID] {
			drv.Rules = append(drv.Rules, rule{
				ID:               f.RuleID,
				ShortDescription: &text{Text: f.Title},
			})
			ruleIdx[f.Tool][f.RuleID] = true
		}
		rep.Runs[i].Results = append(rep.Runs[i].Results, fromFinding(f))
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("sarif: marshal: %w", err)
	}
	return append(data, '\n'), nil
}

func fromFinding(f finding.Finding) result {
	props := map[string]any{"severity": string(f.Severity)}
	for k, v := range f.Properties {
		if _, ok := consumedProps[k]; ok {
			continue
		}
		props[k] = v
	}
	res := result{
		RuleID:     f.RuleID,
		Level:      levelOf(f.Severity),
		Message:    text{Text: f.Message},
		Properties: props,
	}
	if f.Location.Path != "" {
		pl := physicalLocation{
			ArtifactLocation: artifactLocation{URI: f.Location.Path},
		}
		if f.Location.StartLine != 0 || f.Location.EndLine != 0 {
			pl.Region = &region{
				StartLine: f.Location.StartLine,
				EndLine:   f.Location.EndLine,
			}
		}
		res.Locations = []location{{PhysicalLocation: pl}}
	}
	return res
}

func levelOf(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical, finding.SeverityHigh:
		return "error"
	case finding.SeverityMedium:
		return "warning"
	case finding.SeverityLow, finding.SeverityInfo:
		return "note"
	}
	return "warning"
}

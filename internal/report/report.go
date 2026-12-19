package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

type Summary struct {
	Total      int
	BySeverity map[finding.Severity]int
	Triaged    int
	Dismissed  int
	Confirmed  int
	Untriaged  int
}

func Summarize(findings []finding.Finding) Summary {
	s := Summary{
		Total:      len(findings),
		BySeverity: map[finding.Severity]int{},
	}
	for _, f := range findings {
		s.BySeverity[f.Severity]++
		switch f.Status {
		case finding.StatusDismissed:
			s.Dismissed++
			s.Triaged++
		case finding.StatusTriaged, finding.StatusConfirmed:
			s.Triaged++
			if f.Status == finding.StatusConfirmed {
				s.Confirmed++
			}
		default:
			s.Untriaged++
		}
	}
	return s
}

// Markdown renders a human-readable report. Dismissed findings are listed in a
// separate section.
func Markdown(findings []finding.Finding) string {
	s := Summarize(findings)

	active := make([]finding.Finding, 0, len(findings))
	dismissed := make([]finding.Finding, 0)
	for _, f := range findings {
		if f.Status == finding.StatusDismissed {
			dismissed = append(dismissed, f)
			continue
		}
		active = append(active, f)
	}

	var b strings.Builder
	b.WriteString("# Security Findings Report\n\n")
	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- Total findings: %d\n", s.Total)
	fmt.Fprintf(&b, "- Triaged: %d\n", s.Triaged)
	fmt.Fprintf(&b, "- Confirmed: %d\n", s.Confirmed)
	fmt.Fprintf(&b, "- Dismissed: %d\n", s.Dismissed)
	fmt.Fprintf(&b, "- Untriaged: %d\n\n", s.Untriaged)

	b.WriteString("### By Severity\n\n")
	b.WriteString("| Severity | Count |\n")
	b.WriteString("| --- | ---: |\n")
	for _, sev := range severityOrder() {
		fmt.Fprintf(&b, "| %s | %d |\n", sev, s.BySeverity[sev])
	}
	b.WriteString("\n")

	b.WriteString("## Findings\n\n")
	if len(active) == 0 {
		b.WriteString("No active findings.\n\n")
	} else {
		for _, f := range active {
			writeFinding(&b, f)
		}
	}

	b.WriteString("## Dismissed Findings\n\n")
	if len(dismissed) == 0 {
		b.WriteString("No dismissed findings.\n")
	} else {
		for _, f := range dismissed {
			writeFinding(&b, f)
		}
	}

	return strings.TrimRight(b.String(), "\n") + "\n"
}

func writeFinding(b *strings.Builder, f finding.Finding) {
	fmt.Fprintf(b, "### %s\n\n", displayTitle(f))
	fmt.Fprintf(b, "- ID: `%s`\n", f.ID)
	fmt.Fprintf(b, "- Tool: %s\n", f.Tool)
	fmt.Fprintf(b, "- Rule: %s\n", f.RuleID)
	fmt.Fprintf(b, "- Severity: %s\n", f.Severity)
	fmt.Fprintf(b, "- Status: %s\n", f.Status)
	fmt.Fprintf(b, "- Location: %s\n", formatLocation(f.Location))
	if f.Message != "" {
		fmt.Fprintf(b, "- Message: %s\n", f.Message)
	}
	if f.Triage != nil {
		fmt.Fprintf(b, "- Exploitable: %t\n", f.Triage.Exploitable)
		fmt.Fprintf(b, "- Reachable: %t\n", f.Triage.Reachable)
		fmt.Fprintf(b, "- Triage severity: %s\n", f.Triage.Severity)
		if strings.TrimSpace(f.Triage.Rationale) != "" {
			fmt.Fprintf(b, "- Rationale: %s\n", strings.TrimSpace(f.Triage.Rationale))
		}
	}
	b.WriteString("\n")
}

func displayTitle(f finding.Finding) string {
	if strings.TrimSpace(f.Title) != "" {
		return f.Title
	}
	if strings.TrimSpace(f.RuleID) != "" {
		return f.RuleID
	}
	return f.ID
}

func formatLocation(loc finding.Location) string {
	if loc.Path == "" {
		return "(unknown)"
	}
	if loc.StartLine <= 0 {
		return loc.Path
	}
	if loc.EndLine > 0 && loc.EndLine != loc.StartLine {
		return fmt.Sprintf("%s:%d-%d", loc.Path, loc.StartLine, loc.EndLine)
	}
	return fmt.Sprintf("%s:%d", loc.Path, loc.StartLine)
}

func severityOrder() []finding.Severity {
	return []finding.Severity{
		finding.SeverityCritical,
		finding.SeverityHigh,
		finding.SeverityMedium,
		finding.SeverityLow,
		finding.SeverityInfo,
	}
}

// SARIF renders findings as a SARIF 2.1.0 document.
func SARIF(findings []finding.Finding) ([]byte, error) {
	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs:    []sarifRun{buildRun(findings)},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(log); err != nil {
		return nil, fmt.Errorf("encode sarif: %w", err)
	}
	return buf.Bytes(), nil
}

func buildRun(findings []finding.Finding) sarifRun {
	rulesByID := map[string]sarifRule{}
	results := make([]sarifResult, 0, len(findings))

	for _, f := range findings {
		ruleID := f.RuleID
		if ruleID == "" {
			ruleID = f.ID
		}
		if _, ok := rulesByID[ruleID]; !ok {
			rulesByID[ruleID] = sarifRule{
				ID:   ruleID,
				Name: ruleID,
				ShortDescription: sarifMessage{
					Text: firstNonEmpty(f.Title, f.RuleID, f.ID),
				},
			}
		}

		level := sarifLevel(f.Severity)
		result := sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMessage{Text: firstNonEmpty(f.Message, f.Title, f.RuleID)},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: f.Location.Path},
						Region:           sarifRegion{StartLine: f.Location.StartLine, EndLine: f.Location.EndLine},
					},
				},
			},
			Properties: map[string]any{
				"findingId": f.ID,
				"status":    string(f.Status),
				"tool":      f.Tool,
				"severity":  string(f.Severity),
			},
		}
		if f.Triage != nil {
			result.Properties["triage"] = map[string]any{
				"exploitable": f.Triage.Exploitable,
				"reachable":   f.Triage.Reachable,
				"severity":    string(f.Triage.Severity),
				"rationale":   f.Triage.Rationale,
			}
		}
		results = append(results, result)
	}

	rules := make([]sarifRule, 0, len(rulesByID))
	for _, r := range rulesByID {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	return sarifRun{
		Tool: sarifTool{
			Driver: sarifDriver{
				Name:  "redgreen",
				Rules: rules,
			},
		},
		Results: results,
	}
}

func sarifLevel(sev finding.Severity) string {
	switch sev {
	case finding.SeverityCritical, finding.SeverityHigh:
		return "error"
	case finding.SeverityMedium:
		return "warning"
	case finding.SeverityLow:
		return "note"
	default:
		return "none"
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	Name             string       `json:"name,omitempty"`
	ShortDescription sarifMessage `json:"shortDescription,omitempty"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level,omitempty"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine,omitempty"`
	EndLine   int `json:"endLine,omitempty"`
}

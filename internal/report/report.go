package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/fingerprint"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/scrub"
)

// Buckets group findings by what the pipeline established about them. A
// finding lands in exactly one bucket: confirmed and refuted come from the
// proof verdict, dismissed from triage, and the rest are inconclusive or
// unproven.
const (
	bucketConfirmed    = "confirmed"
	bucketInconclusive = "inconclusive"
	bucketUnproven     = "unproven"
	bucketRefuted      = "refuted"
	bucketDismissed    = "dismissed"
)

// bucketOrder is the order of the markdown sections.
var bucketOrder = []string{bucketConfirmed, bucketInconclusive, bucketUnproven, bucketRefuted, bucketDismissed}

type Summary struct {
	Total        int
	BySeverity   map[finding.Severity]int
	Triaged      int // findings with a triage verdict
	Untriaged    int // findings without one; a proof does not count as triage
	Confirmed    int
	Inconclusive int
	Unproven     int
	Refuted      int
	Dismissed    int
}

func bucket(f finding.Finding) string {
	verdict := ""
	if f.Proof != nil {
		verdict = f.Proof.Verdict
	}
	switch {
	case f.Status == finding.StatusConfirmed || verdict == "confirmed":
		return bucketConfirmed
	case verdict == "refuted":
		return bucketRefuted
	case f.Status == finding.StatusDismissed:
		return bucketDismissed
	case verdict == "inconclusive":
		return bucketInconclusive
	default:
		return bucketUnproven
	}
}

// hasTriage reports whether the AI triage step left a verdict on f.
func hasTriage(f finding.Finding) bool {
	return f.Triage != nil || f.Status == finding.StatusTriaged || f.Status == finding.StatusDismissed
}

func Summarize(findings []finding.Finding) Summary {
	s := Summary{
		Total:      len(findings),
		BySeverity: map[finding.Severity]int{},
	}
	for _, f := range findings {
		s.BySeverity[f.Severity]++
		if hasTriage(f) {
			s.Triaged++
		} else {
			s.Untriaged++
		}
		switch bucket(f) {
		case bucketConfirmed:
			s.Confirmed++
		case bucketInconclusive:
			s.Inconclusive++
		case bucketUnproven:
			s.Unproven++
		case bucketRefuted:
			s.Refuted++
		case bucketDismissed:
			s.Dismissed++
		}
	}
	return s
}

// Markdown renders a human-readable report, one section per bucket.
func Markdown(findings []finding.Finding) string {
	s := Summarize(findings)

	byBucket := make(map[string][]finding.Finding, len(bucketOrder))
	for _, f := range findings {
		byBucket[bucket(f)] = append(byBucket[bucket(f)], f)
	}

	var b strings.Builder
	b.WriteString("# Security Findings Report\n\n")
	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- Total findings: %d\n", s.Total)
	fmt.Fprintf(&b, "- Triaged: %d\n", s.Triaged)
	fmt.Fprintf(&b, "- Untriaged: %d\n", s.Untriaged)
	fmt.Fprintf(&b, "- Confirmed: %d\n", s.Confirmed)
	fmt.Fprintf(&b, "- Inconclusive: %d\n", s.Inconclusive)
	fmt.Fprintf(&b, "- Unproven: %d\n", s.Unproven)
	fmt.Fprintf(&b, "- Refuted: %d\n", s.Refuted)
	fmt.Fprintf(&b, "- Dismissed: %d\n\n", s.Dismissed)

	b.WriteString("### By Severity\n\n")
	b.WriteString("| Severity | Count |\n")
	b.WriteString("| --- | ---: |\n")
	for _, sev := range severityOrder() {
		fmt.Fprintf(&b, "| %s | %d |\n", sev, s.BySeverity[sev])
	}
	b.WriteString("\n")

	writeMalicious(&b, findings)

	if unchecked := uncheckedManifests(findings); len(unchecked) > 0 {
		b.WriteString("## Dependency manifests not checked\n\n")
		b.WriteString("No proof oracle reads these files, so their pinned versions are not verified:\n\n")
		for _, m := range unchecked {
			fmt.Fprintf(&b, "- %s\n", escapeMarkdown(m))
		}
		b.WriteString("\n")
	}

	for _, name := range bucketOrder {
		fmt.Fprintf(&b, "## %s\n\n", sectionTitle(name))
		list := byBucket[name]
		if len(list) == 0 {
			fmt.Fprintf(&b, "No %s findings.\n\n", name)
			continue
		}
		for _, f := range list {
			writeFinding(&b, f)
		}
	}

	return strings.TrimRight(b.String(), "\n") + "\n"
}

// writeMalicious lists packages published to do harm. Upgrading does not undo
// what they may already have done, so they are named ahead of everything else.
func writeMalicious(b *strings.Builder, findings []finding.Finding) {
	var list []finding.Finding
	for _, f := range findings {
		if strings.HasPrefix(f.RuleID, "MAL-") && bucket(f) != bucketRefuted {
			list = append(list, f)
		}
	}
	if len(list) == 0 {
		return
	}
	b.WriteString("## Malicious packages\n\n")
	b.WriteString("Remove these and rotate any credentials the machine that installed them could read:\n\n")
	for _, f := range list {
		fmt.Fprintf(b, "- %s in %s: %s\n", escapeMarkdown(f.RuleID), escapeMarkdown(formatLocation(f.Location)), escapeMarkdown(f.Message))
	}
	b.WriteString("\n")
}

func sectionTitle(bucketName string) string {
	return strings.ToUpper(bucketName[:1]) + bucketName[1:]
}

var markdownFieldReplacer = strings.NewReplacer(
	`\`, `\\`,
	"\r\n", " ",
	"\r", " ",
	"\n", " ",
	"#", `\#`,
	"*", `\*`,
	"_", `\_`,
	"`", "\\`",
	"<", `\<`,
	"[", `\[`,
	"]", `\]`,
)

var idFieldReplacer = strings.NewReplacer(
	"\r\n", " ",
	"\r", " ",
	"\n", " ",
	"`", "",
)

func sanitizeID(s string) string {
	return idFieldReplacer.Replace(strings.TrimSpace(s))
}

func escapeMarkdown(s string) string {
	return markdownFieldReplacer.Replace(strings.TrimSpace(s))
}

func writeFinding(b *strings.Builder, f finding.Finding) {
	fmt.Fprintf(b, "### %s\n\n", escapeMarkdown(displayTitle(f)))
	fmt.Fprintf(b, "- ID: `%s`\n", sanitizeID(f.ID))
	fmt.Fprintf(b, "- Tool: %s\n", escapeMarkdown(f.Tool))
	fmt.Fprintf(b, "- Rule: %s\n", escapeMarkdown(f.RuleID))
	fmt.Fprintf(b, "- Severity: %s\n", escapeMarkdown(string(f.Severity)))
	fmt.Fprintf(b, "- Status: %s\n", escapeMarkdown(string(f.Status)))
	fmt.Fprintf(b, "- Location: %s\n", escapeMarkdown(formatLocation(f.Location)))
	if msg := escapeMarkdown(f.Message); msg != "" {
		fmt.Fprintf(b, "- Message: %s\n", msg)
	}
	if f.Proof != nil {
		fmt.Fprintf(b, "- Proof: %s\n", escapeMarkdown(proofLine(f.Proof)))
		if ev := escapeMarkdown(scrub.Snippet(f.Proof.Evidence)); ev != "" {
			fmt.Fprintf(b, "- Evidence: %s\n", ev)
		}
	}
	if f.Triage != nil {
		fmt.Fprintf(b, "- Exploitable: %t\n", f.Triage.Exploitable)
		fmt.Fprintf(b, "- Reachable: %t\n", f.Triage.Reachable)
		fmt.Fprintf(b, "- Triage severity: %s\n", escapeMarkdown(string(f.Triage.Severity)))
		if rat := escapeMarkdown(f.Triage.Rationale); rat != "" {
			fmt.Fprintf(b, "- Rationale: %s\n", rat)
		}
	}
	b.WriteString("\n")
}

// proofLine is the verdict and oracle, e.g. "refuted (oracle: config)".
func proofLine(p *finding.Proof) string {
	if p.Oracle == "" {
		return p.Verdict
	}
	return fmt.Sprintf("%s (oracle: %s)", p.Verdict, p.Oracle)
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
				"bucket":    bucket(f),
				"tool":      f.Tool,
				"severity":  string(f.Severity),
			},
		}
		if f.ID != "" {
			result.PartialFingerprints = map[string]string{"redgreen/" + fingerprint.Version: f.ID}
		}
		if f.Proof != nil {
			result.Properties["proofVerdict"] = f.Proof.Verdict
			result.Properties["proofOracle"] = f.Proof.Oracle
			result.Properties["proofEvidence"] = scrub.Snippet(f.Proof.Evidence)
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
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level,omitempty"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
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

// uncheckedManifests lists, sorted and without repeats, the dependency
// manifests in findings that no oracle can check.
func uncheckedManifests(findings []finding.Finding) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		if !proof.UncheckedManifest(f) {
			continue
		}
		p := fingerprint.NormalizePath(f.Location.Path)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

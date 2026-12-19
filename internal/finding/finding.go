// Package finding defines the internal finding model shared by every stage.
// It maps one-to-one onto a SARIF 2.1.0 result so reports need no translation.
package finding

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Status tracks how far a finding has travelled through the pipeline.
type Status string

const (
	StatusRaw       Status = "raw"       // straight from a scanner
	StatusTriaged   Status = "triaged"   // judged by the AI adapter
	StatusConfirmed Status = "confirmed" // proven by a non-AI oracle
	StatusDismissed Status = "dismissed" // triage said not exploitable
)

type Location struct {
	Path      string `json:"path"`
	StartLine int    `json:"startLine,omitempty"`
	EndLine   int    `json:"endLine,omitempty"`
}

// Triage is the AI verdict. Only the adapter layer fills it in.
type Triage struct {
	Exploitable bool     `json:"exploitable"`
	Reachable   bool     `json:"reachable"`
	Severity    Severity `json:"severity"`
	Rationale   string   `json:"rationale"`
}

type Finding struct {
	ID          string            `json:"id"`          // stable fingerprint, see Fingerprint in dedup
	Tool        string            `json:"tool"`        // gitleaks, trivy, ...
	RuleID      string            `json:"ruleId"`
	Title       string            `json:"title"`
	Message     string            `json:"message"`
	Severity    Severity          `json:"severity"`
	Location    Location          `json:"location"`
	Status      Status            `json:"status"`
	Triage      *Triage           `json:"triage,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
}

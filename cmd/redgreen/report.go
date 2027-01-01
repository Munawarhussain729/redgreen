package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest/store"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/report"
	"github.com/Munawarhussain729/redgreen/internal/scrub"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

const (
	reportMDFile    = ".redgreen/report.md"
	reportSARIFFile = ".redgreen/report.sarif"
)

// reportSummary is the result of one report run; it doubles as the MCP
// tool's structured output.
type reportSummary struct {
	Total        int    `json:"total"`
	Confirmed    int    `json:"confirmed"`
	Dismissed    int    `json:"dismissed"`
	Untriaged    int    `json:"untriaged"`
	Triaged      int    `json:"triaged"`
	Inconclusive int    `json:"inconclusive"`
	Refuted      int    `json:"refuted"`
	Unproven     int    `json:"unproven"`
	MarkdownPath string `json:"markdownPath"`
	SARIFPath    string `json:"sarifPath"`
}

func (s *reportSummary) text() string {
	return fmt.Sprintf("%d findings (%d confirmed, %d inconclusive, %d refuted, %d dismissed, %d unproven; %d triaged, %d untriaged) -> %s, %s",
		s.Total, s.Confirmed, s.Inconclusive, s.Refuted, s.Dismissed, s.Unproven, s.Triaged, s.Untriaged, s.MarkdownPath, s.SARIFPath)
}

const reportUsage = "usage: redgreen report <dir>"

func runReport(_ context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, reportUsage)
		return 2
	}
	s, err := reportDir(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", scrub.Line(err.Error()))
		return 1
	}
	fmt.Println(s.text())
	return 0
}

// reportDir merges triage and proof state into
// dir/.redgreen/report.md and dir/.redgreen/report.sarif.
func reportDir(dir string) (*reportSummary, error) {
	_, s, err := writeReport(dir, true)
	return s, err
}

// writeReport is reportDir that also returns the merged findings, so the
// check can judge them without reading the report back. withTriage adds the
// verdicts in triaged.json, a file the scanned project can write, so check
// leaves it out.
func writeReport(dir string, withTriage bool) ([]finding.Finding, *reportSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, nil, err
	}
	var findings []finding.Finding
	var scanned bool
	var err error
	if withTriage {
		findings, scanned, err = loadReportFindings(dir)
	} else {
		findings, err = loadFindings(dir)
		scanned = true
	}
	if err != nil {
		return nil, nil, err
	}

	records, err := store.Load(dir)
	if err == nil {
		if scanned {
			records = knownRecords(records, findings)
		}
		findings = mergeProofs(findings, records)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}

	mdPath := filepath.Join(dir, reportMDFile)
	sarifPath := filepath.Join(dir, reportSARIFFile)
	if err := os.MkdirAll(filepath.Dir(mdPath), 0o755); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(mdPath, []byte(report.Markdown(findings)), 0o644); err != nil {
		return nil, nil, err
	}
	sarifData, err := report.SARIF(findings)
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(sarifPath, sarifData, 0o644); err != nil {
		return nil, nil, err
	}

	s := report.Summarize(findings)
	return findings, &reportSummary{
		Total:        s.Total,
		Confirmed:    s.Confirmed,
		Dismissed:    s.Dismissed,
		Untriaged:    s.Untriaged,
		Triaged:      s.Triaged,
		Inconclusive: s.Inconclusive,
		Refuted:      s.Refuted,
		Unproven:     s.Unproven,
		MarkdownPath: mdPath,
		SARIFPath:    sarifPath,
	}, nil
}

// loadReportFindings starts from the latest scan and adds the triage verdicts
// of findings still in it. scanned is false when only triage output exists.
func loadReportFindings(dir string) (findings []finding.Finding, scanned bool, err error) {
	var doc triagedDoc
	data, err := os.ReadFile(filepath.Join(dir, triagedFile))
	switch {
	case err == nil && triageTrusted(dir, data):
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, false, err
		}
	case err == nil:
		// not written by this machine's triage: a project may have committed it
		data = nil
	case !os.IsNotExist(err):
		return nil, false, err
	}
	// triage files from before secret scrubbing may hold a literal value
	for i := range doc.Findings {
		scrub.Finding(&doc.Findings[i])
	}
	// only proofs confirm; older versions also wrote it for AI verdicts
	for i := range doc.Findings {
		if doc.Findings[i].Status == finding.StatusConfirmed {
			doc.Findings[i].Status = finding.StatusTriaged
		}
	}

	findings, err = loadFindings(dir)
	if errors.Is(err, os.ErrNotExist) && data != nil {
		return doc.Findings, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	judged := make(map[string]finding.Finding, len(doc.Findings))
	for _, f := range doc.Findings {
		judged[f.ID] = f
	}
	for i := range findings {
		if f, ok := judged[findings[i].ID]; ok {
			findings[i].Status, findings[i].Severity, findings[i].Triage = f.Status, f.Severity, f.Triage
		}
	}
	return findings, true, nil
}

// knownRecords drops proofs of findings that are not in the latest scan.
func knownRecords(records []store.Record, findings []finding.Finding) []store.Record {
	known := make(map[string]bool, len(findings))
	for _, f := range findings {
		known[f.ID] = true
	}
	var out []store.Record
	for _, rec := range records {
		if known[rec.Result.FindingID] || known[rec.Finding.ID] {
			out = append(out, rec)
		}
	}
	return out
}

func mergeProofs(findings []finding.Finding, records []store.Record) []finding.Finding {
	index := make(map[string]int, len(findings))
	out := make([]finding.Finding, len(findings))
	copy(out, findings)
	for i := range out {
		index[out[i].ID] = i
	}

	for _, rec := range records {
		id := rec.Result.FindingID
		if id == "" {
			id = rec.Finding.ID
		}
		i, ok := index[id]
		if !ok {
			f := rec.Finding
			if f.ID == "" {
				f.ID = id
			}
			if f.Status == "" {
				f.Status = finding.StatusRaw
			}
			if rec.Result.Verdict == proof.VerdictConfirmed {
				f.Status = finding.StatusConfirmed
			}
			f.Proof = proofOf(rec.Result)
			index[f.ID] = len(out)
			out = append(out, f)
			continue
		}
		if rec.Result.Verdict == proof.VerdictConfirmed {
			out[i].Status = finding.StatusConfirmed
		}
		// one verdict per finding: a confirmed proof is never replaced
		if out[i].Proof == nil || out[i].Proof.Verdict != string(proof.VerdictConfirmed) {
			out[i].Proof = proofOf(rec.Result)
		}
	}
	return out
}

// proofOf keeps the verdict, oracle and redacted evidence of a proof result.
func proofOf(res proof.Result) *finding.Proof {
	return &finding.Proof{
		Verdict:  string(res.Verdict),
		Oracle:   res.Oracle,
		Evidence: scrub.Snippet(res.Evidence),
	}
}

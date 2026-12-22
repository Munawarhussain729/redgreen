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
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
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
	MarkdownPath string `json:"markdownPath"`
	SARIFPath    string `json:"sarifPath"`
}

func (s *reportSummary) text() string {
	return fmt.Sprintf("%d findings (%d confirmed, %d dismissed, %d untriaged) -> %s, %s",
		s.Total, s.Confirmed, s.Dismissed, s.Untriaged, s.MarkdownPath, s.SARIFPath)
}

func runReport(_ context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: redgreen report <dir>")
		return 2
	}
	s, err := reportDir(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}
	fmt.Println(s.text())
	return 0
}

// reportDir merges triage and proof state into
// dir/.redgreen/report.md and dir/.redgreen/report.sarif.
func reportDir(dir string) (*reportSummary, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	findings, err := loadReportFindings(dir)
	if err != nil {
		return nil, err
	}

	records, err := store.Load(dir)
	if err == nil {
		findings = mergeProofs(findings, records)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	mdPath := filepath.Join(dir, reportMDFile)
	sarifPath := filepath.Join(dir, reportSARIFFile)
	if err := os.MkdirAll(filepath.Dir(mdPath), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(mdPath, []byte(report.Markdown(findings)), 0o644); err != nil {
		return nil, err
	}
	sarifData, err := report.SARIF(findings)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(sarifPath, sarifData, 0o644); err != nil {
		return nil, err
	}

	s := report.Summarize(findings)
	return &reportSummary{
		Total:        s.Total,
		Confirmed:    s.Confirmed,
		Dismissed:    s.Dismissed,
		Untriaged:    s.Untriaged,
		MarkdownPath: mdPath,
		SARIFPath:    sarifPath,
	}, nil
}

func loadReportFindings(dir string) ([]finding.Finding, error) {
	triagedPath := filepath.Join(dir, triagedFile)
	data, err := os.ReadFile(triagedPath)
	if err == nil {
		var doc triagedDoc
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, err
		}
		return doc.Findings, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}

	data, err = os.ReadFile(filepath.Join(dir, ".redgreen", "findings.sarif"))
	if err != nil {
		return nil, err
	}
	findings, err := sarif.Parse(data)
	if err != nil {
		return nil, err
	}
	for i := range findings {
		if findings[i].ID == "" {
			findings[i].ID = stage1.Fingerprint(findings[i])
		}
	}
	return findings, nil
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
			index[f.ID] = len(out)
			out = append(out, f)
			continue
		}
		if rec.Result.Verdict == proof.VerdictConfirmed {
			out[i].Status = finding.StatusConfirmed
		}
	}
	return out
}

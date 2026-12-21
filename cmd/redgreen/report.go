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
)

const (
	reportMDFile    = ".redgreen/report.md"
	reportSARIFFile = ".redgreen/report.sarif"
)

func runReport(_ context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: redgreen report <dir>")
		return 2
	}
	dir := args[0]

	findings, err := loadReportFindings(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}

	records, err := store.Load(dir)
	if err == nil {
		findings = mergeProofs(findings, records)
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}

	mdPath := filepath.Join(dir, reportMDFile)
	sarifPath := filepath.Join(dir, reportSARIFFile)
	if err := os.MkdirAll(filepath.Dir(mdPath), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}
	if err := os.WriteFile(mdPath, []byte(report.Markdown(findings)), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}
	sarifData, err := report.SARIF(findings)
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}
	if err := os.WriteFile(sarifPath, sarifData, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		return 1
	}

	s := report.Summarize(findings)
	fmt.Printf("%d findings (%d confirmed, %d dismissed, %d untriaged) -> %s, %s\n",
		s.Total, s.Confirmed, s.Dismissed, s.Untriaged, mdPath, sarifPath)
	return 0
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

package main

import (
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func TestBaselineLeavesOutRefutedFindings(t *testing.T) {
	rep := &proof.Report{
		Findings: []finding.Finding{
			{ID: "a", RuleID: "r1", Location: finding.Location{Path: "go.sum"}},
			{ID: "b", RuleID: "r2", Location: finding.Location{Path: "go.sum"}},
			{ID: "c", RuleID: "r3", Location: finding.Location{Path: "go.sum"}},
		},
		Results: []proof.Result{
			{FindingID: "a", Verdict: proof.VerdictConfirmed},
			{FindingID: "b", Verdict: proof.VerdictRefuted},
			{FindingID: "c", Verdict: proof.VerdictInconclusive},
		},
	}
	got := unrefuted(rep)
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "c" {
		t.Fatalf("unrefuted = %v, want findings a and c", got)
	}
}

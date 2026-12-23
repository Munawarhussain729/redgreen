package main

import "testing"

func TestMatchFindingToItem(t *testing.T) {
	tests := []struct {
		name string
		f    Finding
		item Item
		want bool
	}{
		{
			name: "line match within 2",
			f:    Finding{Location: Location{Path: "server.js", StartLine: 15}},
			item: Item{ID: "x", File: "server.js", Line: 13, Class: "injection", Vulnerable: true},
			want: true,
		},
		{
			name: "line exact",
			f:    Finding{Location: Location{Path: "server.js", StartLine: 13}},
			item: Item{ID: "x", File: "server.js", Line: 13, Class: "injection", Vulnerable: true},
			want: true,
		},
		{
			name: "line too far",
			f:    Finding{Location: Location{Path: "server.js", StartLine: 16}},
			item: Item{ID: "x", File: "server.js", Line: 13, Class: "injection", Vulnerable: true},
			want: false,
		},
		{
			name: "different file",
			f:    Finding{Location: Location{Path: "other.js", StartLine: 13}},
			item: Item{ID: "x", File: "server.js", Line: 13, Class: "injection", Vulnerable: true},
			want: false,
		},
		{
			name: "normalized path",
			f:    Finding{Location: Location{Path: "./app/server.js", StartLine: 5}},
			item: Item{ID: "x", File: "app/server.js", Line: 5, Class: "xss", Vulnerable: true},
			want: true,
		},
		{
			name: "dependency package match",
			f: Finding{
				Location: Location{Path: "package-lock.json", StartLine: 1},
				Message:  "Package: lodash\nInstalled Version: 4.17.20\nFixed Version: 4.17.21",
			},
			item: Item{ID: "lodash", File: "package-lock.json", Class: "dependency", Package: "lodash", Vulnerable: true},
			want: true,
		},
		{
			name: "dependency package mismatch",
			f: Finding{
				Location: Location{Path: "package-lock.json", StartLine: 1},
				Message:  "Package: minimist\nInstalled Version: 1.2.0\nFixed Version: 1.2.6",
			},
			item: Item{ID: "lodash", File: "package-lock.json", Class: "dependency", Package: "lodash", Vulnerable: true},
			want: false,
		},
		{
			name: "dependency osv style message",
			f: Finding{
				Location: Location{Path: "package-lock.json"},
				Message:  "Package 'lodash@4.17.20' is vulnerable to CVE-2021-23337",
			},
			item: Item{ID: "lodash", File: "package-lock.json", Class: "dependency", Package: "lodash", Vulnerable: true},
			want: true,
		},
		{
			name: "no line for code item",
			f:    Finding{Location: Location{Path: "server.js", StartLine: 0}},
			item: Item{ID: "x", File: "server.js", Line: 13, Class: "injection", Vulnerable: true},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MatchFindingToItem(tt.f, tt.item); got != tt.want {
				t.Fatalf("MatchFindingToItem()=%v want %v", got, tt.want)
			}
		})
	}
}

func TestMatchFindingsUnlisted(t *testing.T) {
	items := []Item{{ID: "a", File: "a.js", Line: 10, Class: "xss", Vulnerable: true}}
	findings := []Finding{
		{RuleID: "r1", Location: Location{Path: "a.js", StartLine: 10}},
		{RuleID: "r2", Location: Location{Path: "b.js", StartLine: 1}},
	}
	matched, unlisted := MatchFindings(items, findings)
	if len(matched["a"]) != 1 {
		t.Fatalf("matched=%v", matched)
	}
	if len(unlisted) != 1 || unlisted[0].RuleID != "r2" {
		t.Fatalf("unlisted=%v", unlisted)
	}
}

func TestScoreApp(t *testing.T) {
	items := []Item{
		{ID: "v1", File: "a.js", Line: 10, Class: "injection", Vulnerable: true},
		{ID: "trap", File: "a.js", Line: 20, Class: "injection", Vulnerable: false},
		{ID: "v2", File: "b.js", Line: 1, Class: "xss", Vulnerable: true},
	}
	findings := []Finding{
		{ID: "f1", RuleID: "R1", Tool: "t", Location: Location{Path: "a.js", StartLine: 10}, Message: "m"},
		{ID: "ftrap", RuleID: "R2", Tool: "t", Location: Location{Path: "a.js", StartLine: 20}, Message: "m"},
		{ID: "f3", RuleID: "R3", Tool: "t", Location: Location{Path: "x.js", StartLine: 1}, Message: "m"},
	}
	proofs := []ProofRecord{
		{Finding: Finding{ID: "f1", RuleID: "R1", Tool: "t", Location: Location{Path: "a.js", StartLine: 10}, Message: "m"}, Result: ProofResult{FindingID: "f1", Verdict: "confirmed"}},
		{Finding: Finding{ID: "ftrap", RuleID: "R2", Tool: "t", Location: Location{Path: "a.js", StartLine: 20}, Message: "m"}, Result: ProofResult{FindingID: "ftrap", Verdict: "confirmed"}},
	}
	lockStates := []StatusEntry{{FindingID: "f1", State: "red"}}
	verifyStates := []StatusEntry{{FindingID: "f1", State: "green"}}

	rep := ScoreApp("app", items, findings, proofs, lockStates, verifyStates, 1.5)
	if rep.ScanRecall != 1 || rep.TotalVulnerable != 2 {
		t.Fatalf("recall=%d/%d", rep.ScanRecall, rep.TotalVulnerable)
	}
	if rep.TrapsFlagged != 1 || rep.TotalTraps != 1 {
		t.Fatalf("traps=%d/%d", rep.TrapsFlagged, rep.TotalTraps)
	}
	if rep.VulnConfirmed != 1 {
		t.Fatalf("vuln confirmed=%d", rep.VulnConfirmed)
	}
	if rep.TrapsConfirmed != 1 {
		t.Fatalf("trap confirmed=%d", rep.TrapsConfirmed)
	}
	if rep.LockedRed != 1 || rep.TurnedGreen != 1 {
		t.Fatalf("lock states red=%d green=%d", rep.LockedRed, rep.TurnedGreen)
	}
	if len(rep.Missed) != 1 || rep.Missed[0].ID != "v2" {
		t.Fatalf("missed=%v", rep.Missed)
	}
	if len(rep.Unlisted) != 1 || rep.Unlisted[0].RuleID != "R3" {
		t.Fatalf("unlisted=%v", rep.Unlisted)
	}
	if len(rep.Wrong) == 0 {
		t.Fatalf("expected wrong verdicts")
	}
}

func TestScoreAppDependency(t *testing.T) {
	items := []Item{
		{ID: "lodash", File: "package-lock.json", Class: "dependency", Package: "lodash", Vulnerable: true},
	}
	findings := []Finding{
		{ID: "d1", RuleID: "CVE", Tool: "osv-scanner", Location: Location{Path: "package-lock.json"}, Message: "Package 'lodash@4.17.20' is vulnerable"},
	}
	proofs := []ProofRecord{{Finding: findings[0], Result: ProofResult{FindingID: "d1", Verdict: "confirmed"}}}
	lock := []StatusEntry{{FindingID: "d1", State: "red"}}
	verify := []StatusEntry{{FindingID: "d1", State: "green"}}
	rep := ScoreApp("app", items, findings, proofs, lock, verify, 0)
	if rep.ScanRecall != 1 || rep.VulnConfirmed != 1 || rep.LockedRed != 1 || rep.TurnedGreen != 1 {
		t.Fatalf("rep=%+v", rep)
	}
}

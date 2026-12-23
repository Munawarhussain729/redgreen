package main

import (
	"fmt"
	"sort"
	"strings"
)

type ScoredItem struct {
	Item        Item
	Matched     []Finding
	MatchedIDs  []string
	Verdicts    []string
	LockedRed   bool
	TurnedGreen bool
	StillRed    bool
}

func normPath(p string) string {
	p = strings.TrimPrefix(p, "file://")
	p = strings.TrimPrefix(p, "/src/")
	// checkov reports its container mount without the leading slash
	p = strings.TrimPrefix(p, "src/")
	p = strings.TrimPrefix(p, "./")
	return p
}

func findingPkg(f Finding) string {
	if f.Properties != nil {
		if p := f.Properties["package"]; p != "" {
			return p
		}
	}
	msg := f.Message
	if i := strings.Index(msg, "Package '"); i >= 0 {
		rest := msg[i+len("Package '"):]
		if j := strings.Index(rest, "@"); j >= 0 {
			return rest[:j]
		}
		if j := strings.Index(rest, "'"); j >= 0 {
			return rest[:j]
		}
	}
	for _, line := range strings.Split(msg, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Package:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Package:"))
		}
	}
	// osv-scanner sometimes "Package lodash@1.2.0 is vulnerable"
	if strings.HasPrefix(msg, "Package ") {
		// fallback parse
		fields := strings.Fields(msg)
		if len(fields) >= 2 {
			tok := strings.Trim(fields[1], "'")
			if j := strings.Index(tok, "@"); j > 0 {
				return tok[:j]
			}
		}
	}
	return ""
}

func MatchFindingToItem(f Finding, item Item) bool {
	if normPath(f.Location.Path) != normPath(item.File) {
		return false
	}
	if item.Class == "dependency" || item.Package != "" {
		pkg := findingPkg(f)
		return pkg != "" && pkg == item.Package
	}
	line := f.Location.StartLine
	if line == 0 {
		return false
	}
	d := line - item.Line
	if d < 0 {
		d = -d
	}
	return d <= 2
}

func MatchFindings(items []Item, findings []Finding) (map[string][]Finding, []Finding) {
	matched := map[string][]Finding{}
	var unlisted []Finding
	for _, f := range findings {
		any := false
		for _, it := range items {
			if MatchFindingToItem(f, it) {
				matched[it.ID] = append(matched[it.ID], f)
				any = true
			}
		}
		if !any {
			unlisted = append(unlisted, f)
		}
	}
	return matched, unlisted
}

func verdictsForItem(item Item, matched map[string][]Finding, proofs []ProofRecord) ([]string, []string) {
	fs := matched[item.ID]
	var verdicts []string
	var ids []string
	seenID := map[string]struct{}{}
	for _, f := range fs {
		id, verdict := lookupProofForFinding(f, proofs)
		if id != "" {
			if _, ok := seenID[id]; !ok {
				seenID[id] = struct{}{}
				ids = append(ids, id)
			}
		}
		if verdict != "" {
			verdicts = append(verdicts, verdict)
		}
	}
	sort.Strings(ids)
	return verdicts, ids
}

func lookupProofForFinding(f Finding, proofs []ProofRecord) (string, string) {
	// Prefer exact match on finding identity fields.
	for _, p := range proofs {
		pf := p.Finding
		if sameFinding(pf, f) {
			id := p.Result.FindingID
			if id == "" {
				id = pf.ID
			}
			return id, p.Result.Verdict
		}
	}
	// Fallback: location+rule+tool match (message can differ slightly across formats)
	for _, p := range proofs {
		pf := p.Finding
		if normPath(pf.Location.Path) == normPath(f.Location.Path) &&
			pf.RuleID == f.RuleID && pf.Tool == f.Tool &&
			pf.Location.StartLine == f.Location.StartLine {
			id := p.Result.FindingID
			if id == "" {
				id = pf.ID
			}
			return id, p.Result.Verdict
		}
	}
	// Last fallback: path+line+rule
	for _, p := range proofs {
		pf := p.Finding
		if normPath(pf.Location.Path) == normPath(f.Location.Path) &&
			pf.RuleID == f.RuleID &&
			pf.Location.StartLine == f.Location.StartLine {
			id := p.Result.FindingID
			if id == "" {
				id = pf.ID
			}
			return id, p.Result.Verdict
		}
	}
	return "", ""
}

func sameFinding(a, b Finding) bool {
	return normPath(a.Location.Path) == normPath(b.Location.Path) &&
		a.Location.StartLine == b.Location.StartLine &&
		a.RuleID == b.RuleID &&
		a.Tool == b.Tool &&
		a.Message == b.Message
}

func hasVerdict(verdicts []string, want string) bool {
	for _, v := range verdicts {
		if v == want {
			return true
		}
	}
	return false
}

func stateForAny(states []StatusEntry, ids []string) (string, bool) {
	set := map[string]struct{}{}
	for _, id := range ids {
		set[id] = struct{}{}
	}
	for _, s := range states {
		if _, ok := set[s.FindingID]; ok {
			return s.State, true
		}
	}
	return "", false
}

func ScoreApp(app string, items []Item, findings []Finding, proofs []ProofRecord, lockStates, verifyStates []StatusEntry, scanSeconds float64) AppReport {
	rep := AppReport{App: app, ScanSeconds: scanSeconds}
	matched, unlisted := MatchFindings(items, findings)
	rep.Unlisted = unlisted

	for _, it := range items {
		verdicts, ids := verdictsForItem(it, matched, proofs)
		matchedCount := len(matched[it.ID])
		confirmed := hasVerdict(verdicts, "confirmed")
		refuted := hasVerdict(verdicts, "refuted")

		if it.Vulnerable {
			rep.TotalVulnerable++
			if matchedCount > 0 {
				rep.ScanRecall++
			} else {
				rep.Missed = append(rep.Missed, it)
			}
			if confirmed {
				rep.VulnConfirmed++
			}
			if refuted {
				rep.VulnRefuted++
				rep.Wrong = append(rep.Wrong, fmt.Sprintf("%s: vulnerable item refuted (%s:%d %s)", it.ID, it.File, it.Line, it.Package))
			}
			if st, ok := stateForAny(lockStates, ids); ok && st == "red" {
				rep.LockedRed++
			}
			if st, ok := stateForAny(verifyStates, ids); ok {
				switch st {
				case "green":
					rep.TurnedGreen++
				case "red":
					rep.StillRed++
				}
			}
		} else {
			rep.TotalTraps++
			if matchedCount > 0 {
				rep.TrapsFlagged++
				rep.Wrong = append(rep.Wrong, fmt.Sprintf("%s: trap flagged by scan (%s:%d, %s)", it.ID, it.File, it.Line, matched[it.ID][0].RuleID))
			}
			if confirmed {
				rep.TrapsConfirmed++
				rep.Wrong = append(rep.Wrong, fmt.Sprintf("%s: trap confirmed (%s:%d)", it.ID, it.File, it.Line))
			}
		}
	}

	sort.Slice(rep.Missed, func(i, j int) bool { return rep.Missed[i].ID < rep.Missed[j].ID })
	sort.Strings(rep.Wrong)
	sort.Slice(rep.Unlisted, func(i, j int) bool {
		a, b := rep.Unlisted[i], rep.Unlisted[j]
		if a.Location.Path != b.Location.Path {
			return a.Location.Path < b.Location.Path
		}
		if a.Location.StartLine != b.Location.StartLine {
			return a.Location.StartLine < b.Location.StartLine
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message < b.Message
	})
	return rep
}

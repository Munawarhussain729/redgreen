package main

import (
	"fmt"
	"strings"
)

func renderMarkdown(reports []AppReport) string {
	var b strings.Builder
	b.WriteString("# Benchmark results\n\n")
	b.WriteString("## Per app\n\n")
	b.WriteString("| App | Vuln found/total | Traps flagged | Vuln confirmed | Vuln refuted | Traps confirmed | Locked red | Turned green | Still red | Scan seconds |\n")
	b.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")

	tot := AppReport{App: "total"}
	for _, r := range reports {
		b.WriteString(fmt.Sprintf("| %s | %d/%d | %d/%d | %d | %d | %d | %d | %d | %d | %.2f |\n",
			r.App,
			r.ScanRecall, r.TotalVulnerable,
			r.TrapsFlagged, r.TotalTraps,
			r.VulnConfirmed, r.VulnRefuted, r.TrapsConfirmed,
			r.LockedRed, r.TurnedGreen, r.StillRed,
			r.ScanSeconds,
		))
		tot.TotalVulnerable += r.TotalVulnerable
		tot.TotalTraps += r.TotalTraps
		tot.ScanRecall += r.ScanRecall
		tot.TrapsFlagged += r.TrapsFlagged
		tot.VulnConfirmed += r.VulnConfirmed
		tot.VulnRefuted += r.VulnRefuted
		tot.TrapsConfirmed += r.TrapsConfirmed
		tot.LockedRed += r.LockedRed
		tot.TurnedGreen += r.TurnedGreen
		tot.StillRed += r.StillRed
		tot.ScanSeconds += r.ScanSeconds
		tot.Missed = append(tot.Missed, prefixItems(r.App, r.Missed)...)
		tot.Wrong = append(tot.Wrong, prefixStrings(r.App, r.Wrong)...)
		tot.Unlisted = append(tot.Unlisted, prefixFindings(r.App, r.Unlisted)...)
	}
	b.WriteString(fmt.Sprintf("| %s | %d/%d | %d/%d | %d | %d | %d | %d | %d | %d | %.2f |\n\n",
		tot.App,
		tot.ScanRecall, tot.TotalVulnerable,
		tot.TrapsFlagged, tot.TotalTraps,
		tot.VulnConfirmed, tot.VulnRefuted, tot.TrapsConfirmed,
		tot.LockedRed, tot.TurnedGreen, tot.StillRed,
		tot.ScanSeconds,
	))

	b.WriteString("## Missed vulnerable items\n\n")
	if len(tot.Missed) == 0 {
		b.WriteString("- none\n\n")
	} else {
		for _, it := range tot.Missed {
			b.WriteString(fmt.Sprintf("- %s\n", formatItem(it)))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Wrong verdicts\n\n")
	if len(tot.Wrong) == 0 {
		b.WriteString("- none\n\n")
	} else {
		for _, w := range tot.Wrong {
			b.WriteString(fmt.Sprintf("- %s\n", w))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Unlisted findings\n\n")
	if len(tot.Unlisted) == 0 {
		b.WriteString("- none\n")
	} else {
		for _, f := range tot.Unlisted {
			b.WriteString(fmt.Sprintf("- %s\n", formatFinding(f)))
		}
	}
	return b.String()
}

func prefixItems(app string, items []Item) []Item {
	out := make([]Item, 0, len(items))
	for _, it := range items {
		it.ID = app + "/" + it.ID
		out = append(out, it)
	}
	return out
}

func prefixStrings(app string, ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, app+"/"+s)
	}
	return out
}

func prefixFindings(app string, fs []Finding) []Finding {
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		f.RuleID = app + "/" + f.RuleID
		out = append(out, f)
	}
	return out
}

func formatItem(it Item) string {
	if it.Package != "" {
		return fmt.Sprintf("%s (%s:%s class=%s package=%s)", it.ID, it.File, it.Package, it.Class, it.Package)
	}
	return fmt.Sprintf("%s (%s:%d class=%s)", it.ID, it.File, it.Line, it.Class)
}

func formatFinding(f Finding) string {
	pkg := findingPkg(f)
	if pkg != "" {
		return fmt.Sprintf("%s %s %s package=%s (%s)", f.RuleID, f.Tool, f.Location.Path, pkg, oneLine(f.Message))
	}
	return fmt.Sprintf("%s %s %s:%d (%s)", f.RuleID, f.Tool, f.Location.Path, f.Location.StartLine, oneLine(f.Message))
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		return s[:157] + "..."
	}
	return s
}

package main

import "github.com/Munawarhussain729/redgreen/internal/mcp"

// Annotation sets for the MCP tools. Each says what a tool may do beyond
// reading: writesLocal tools write only their own .redgreen files;
// runsScripts tools execute the project's shell scripts, which can do
// anything and reach the network; sendsExternal tools send finding
// details to an outside provider.
var (
	writesLocal   = mcp.Annotations{Idempotent: true}
	runsScripts   = mcp.Annotations{Destructive: true, OpenWorld: true}
	sendsExternal = mcp.Annotations{OpenWorld: true}
)

// Output schemas mirror the JSON of each tool's structured result. Arrays
// may be null when empty, so they accept both.

func schemaObj(required []string, props map[string]any) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func schemaProp(typ string) map[string]any {
	return map[string]any{"type": typ}
}

func schemaArray(items any) map[string]any {
	return map[string]any{"type": []string{"array", "null"}, "items": items}
}

var (
	strArray = schemaArray(schemaProp("string"))

	issueSchema = schemaObj([]string{"reason", "findingId"}, map[string]any{
		"reason":    schemaProp("string"),
		"findingId": schemaProp("string"),
		"rule":      schemaProp("string"),
		"file":      schemaProp("string"),
		"line":      schemaProp("integer"),
		"verdict":   schemaProp("string"),
		"evidence":  schemaProp("string"),
		"test":      schemaProp("string"),
	})

	savedSchema = schemaObj([]string{"findingId", "path", "runCmd", "state"}, map[string]any{
		"findingId": schemaProp("string"),
		"path":      schemaProp("string"),
		"runCmd":    strArray,
		"state":     schemaProp("string"),
	})

	rejectedSchema = schemaObj([]string{"findingId", "path", "reason"}, map[string]any{
		"findingId": schemaProp("string"),
		"path":      schemaProp("string"),
		"reason":    schemaProp("string"),
	})

	failureSchema = schemaObj([]string{"findingId", "reason"}, map[string]any{
		"findingId": schemaProp("string"),
		"path":      schemaProp("string"),
		"reason":    schemaProp("string"),
	})

	scanOutputSchema = schemaObj([]string{"findings", "toolsRan", "path"}, map[string]any{
		"findings":  schemaProp("integer"),
		"toolsRan":  schemaProp("integer"),
		"path":      schemaProp("string"),
		"unchecked": strArray,
		"notRun":    strArray,
	})

	proveOutputSchema = schemaObj([]string{"total", "confirmed", "refuted", "inconclusive", "path"}, map[string]any{
		"total":        schemaProp("integer"),
		"confirmed":    schemaProp("integer"),
		"refuted":      schemaProp("integer"),
		"inconclusive": schemaProp("integer"),
		"path":         schemaProp("string"),
	})

	lockOutputSchema = schemaObj([]string{"verify", "saved"}, map[string]any{
		"verify":   schemaProp("boolean"),
		"saved":    schemaArray(savedSchema),
		"rejected": schemaArray(rejectedSchema),
		"failed":   schemaArray(failureSchema),
		"red":      schemaArray(issueSchema),
	})

	reportOutputSchema = schemaObj([]string{"total", "confirmed", "dismissed", "untriaged", "triaged", "inconclusive", "refuted", "unproven", "markdownPath", "sarifPath"}, map[string]any{
		"total":        schemaProp("integer"),
		"confirmed":    schemaProp("integer"),
		"dismissed":    schemaProp("integer"),
		"untriaged":    schemaProp("integer"),
		"triaged":      schemaProp("integer"),
		"inconclusive": schemaProp("integer"),
		"refuted":      schemaProp("integer"),
		"unproven":     schemaProp("integer"),
		"markdownPath": schemaProp("string"),
		"sarifPath":    schemaProp("string"),
	})

	checkOutputSchema = schemaObj([]string{"pass", "verified", "findings", "baselined", "suppressed", "refuted", "new", "red", "failures", "markdownPath", "sarifPath"}, map[string]any{
		"pass":         schemaProp("boolean"),
		"verified":     schemaProp("boolean"),
		"findings":     schemaProp("integer"),
		"baselined":    schemaProp("integer"),
		"suppressed":   schemaProp("integer"),
		"refuted":      schemaProp("integer"),
		"new":          schemaProp("integer"),
		"red":          schemaProp("integer"),
		"failures":     schemaArray(issueSchema),
		"markdownPath": schemaProp("string"),
		"sarifPath":    schemaProp("string"),
	})

	triageOutputSchema = schemaObj([]string{"total", "triaged", "likelyExploitable", "dismissed", "untriaged", "path"}, map[string]any{
		"total":              schemaProp("integer"),
		"triaged":            schemaProp("integer"),
		"likelyExploitable":  schemaProp("integer"),
		"dismissed":          schemaProp("integer"),
		"untriaged":          schemaProp("integer"),
		"provenSkipped":      schemaProp("integer"),
		"escalated":          schemaProp("integer"),
		"adapterUnavailable": schemaProp("boolean"),
		"adapterError":       schemaProp("string"),
		"quotaHit":           schemaProp("boolean"),
		"errors":             strArray,
		"path":               schemaProp("string"),
	})
)

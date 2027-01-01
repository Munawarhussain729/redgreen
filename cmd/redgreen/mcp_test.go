package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/mcp"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

func newToolServer(t *testing.T, root string, allowTriage, allowVerify bool) *mcp.Server {
	t.Helper()
	s, err := mcp.NewServer("redgreen", "test", root)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range mcpTools(allowTriage, allowVerify, stage1.DefaultToolTimeout, locktest.DefaultTestTimeout) {
		s.Register(tool)
	}
	return s
}

// serveMCP feeds newline-delimited JSON-RPC input through the server
// and decodes every response line.
func serveMCP(t *testing.T, s *mcp.Server, input string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := s.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("serve: %v", err)
	}
	var resps []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad response line %q: %v", line, err)
		}
		resps = append(resps, m)
	}
	return resps
}

func callTool(t *testing.T, s *mcp.Server, name, args string) map[string]any {
	t.Helper()
	in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name +
		`","arguments":` + args + "}}\n"
	resps := serveMCP(t, s, in)
	if len(resps) != 1 {
		t.Fatalf("responses: %d", len(resps))
	}
	return resps[0]
}

func toolList(t *testing.T, s *mcp.Server) []string {
	t.Helper()
	resps := serveMCP(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`+"\n")
	if len(resps) != 1 {
		t.Fatalf("responses: %d", len(resps))
	}
	res, ok := resps[0]["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", resps[0])
	}
	tools, ok := res["tools"].([]any)
	if !ok {
		t.Fatalf("tools: %v", res["tools"])
	}
	var names []string
	for _, tool := range tools {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	return names
}

func TestToolsListHidesTriageByDefault(t *testing.T) {
	s := newToolServer(t, t.TempDir(), false, false)
	names := toolList(t, s)
	if len(names) != 4 {
		t.Fatalf("tools: %v", names)
	}
	for _, n := range names {
		if n == "redgreen_triage" || n == "redgreen_verify" {
			t.Fatalf("triage and verify must be opt-in: %v", names)
		}
	}
}

func TestToolsListTriageOptIn(t *testing.T) {
	s := newToolServer(t, t.TempDir(), true, true)
	names := toolList(t, s)
	if len(names) != 7 {
		t.Fatalf("tools: %v", names)
	}
	found := false
	for _, n := range names {
		found = found || n == "redgreen_check"
	}
	if !found {
		t.Fatalf("redgreen_check missing with --allow-verify: %v", names)
	}
}

// TestToolsBadInput checks that a call missing dir fails as a protocol
// error and a call on a dir without pipeline state fails as an isError
// result, for every tool.
func TestToolsBadInput(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "does-not-exist")
	for _, name := range []string{
		"redgreen_scan", "redgreen_prove", "redgreen_lock",
		"redgreen_verify", "redgreen_report", "redgreen_triage",
	} {
		s := newToolServer(t, root, true, true)

		resp := callTool(t, s, name, `{}`)
		e, ok := resp["error"].(map[string]any)
		if !ok || e["code"] != float64(-32602) {
			t.Fatalf("%s without dir: %v", name, resp)
		}

		resp = callTool(t, s, name, `{"dir":"`+missing+`"}`)
		res, ok := resp["result"].(map[string]any)
		if !ok || res["isError"] != true {
			t.Fatalf("%s on missing dir: %v", name, resp)
		}
	}
}

func TestLockAndVerifyThroughServer(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "proj")
	rg := filepath.Join(dir, ".redgreen")
	if err := os.MkdirAll(rg, 0o755); err != nil {
		t.Fatal(err)
	}
	// The project carries a live AWS-shaped key; the confirmed proof's
	// reproducer greps for it, so the generated test must stay red.
	if err := os.WriteFile(filepath.Join(dir, "config.yml"),
		[]byte("aws_key: AKIAIOSFODNN7EXAMPLE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proofs := `{"results":[{"finding":{"id":"f1","tool":"gitleaks","ruleId":"aws"},` +
		`"result":{"findingId":"f1","oracle":"secret","verdict":"confirmed",` +
		`"reproducer":{"kind":"secret-regex","expect":"key still present",` +
		`"files":{"path":"config.yml","pattern":"AKIA[0-9A-Z]{16}"}}}}]}`
	if err := os.WriteFile(filepath.Join(rg, "proofs.json"), []byte(proofs), 0o644); err != nil {
		t.Fatal(err)
	}

	s := newToolServer(t, root, false, true)

	resp := callTool(t, s, "redgreen_lock", `{"dir":"`+dir+`"}`)
	res := resp["result"].(map[string]any)
	if res["isError"] == true {
		t.Fatalf("lock failed: %v", res)
	}
	sc := res["structuredContent"].(map[string]any)
	saved, ok := sc["saved"].([]any)
	if !ok || len(saved) != 1 {
		t.Fatalf("saved: %v", sc["saved"])
	}
	if saved[0].(map[string]any)["state"] != "red" {
		t.Fatalf("state: %v", saved[0])
	}
	if _, err := os.Stat(filepath.Join(rg, "tests", "status.json")); err != nil {
		t.Fatal(err)
	}

	resp = callTool(t, s, "redgreen_verify", `{"dir":"`+dir+`"}`)
	res = resp["result"].(map[string]any)
	sc = res["structuredContent"].(map[string]any)
	saved = sc["saved"].([]any)
	if saved[0].(map[string]any)["state"] != "red" {
		t.Fatalf("verify state: %v", saved[0])
	}
}

func TestReportThroughServer(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "proj")
	rg := filepath.Join(dir, ".redgreen")
	if err := os.MkdirAll(rg, 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := sarif.Write([]finding.Finding{{
		ID: "f1", Tool: "gitleaks", RuleID: "aws", Severity: finding.SeverityHigh,
		Location: finding.Location{Path: "config.yml", StartLine: 1},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rg, "findings.sarif"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	s := newToolServer(t, root, false, false)
	resp := callTool(t, s, "redgreen_report", `{"dir":"`+dir+`"}`)
	res := resp["result"].(map[string]any)
	if res["isError"] == true {
		t.Fatalf("report failed: %v", res)
	}
	sc := res["structuredContent"].(map[string]any)
	if sc["total"] != float64(1) {
		t.Fatalf("total: %v", sc["total"])
	}
	for _, f := range []string{"report.md", "report.sarif"} {
		if _, err := os.Stat(filepath.Join(rg, f)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProveThroughServer(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "proj")
	rg := filepath.Join(dir, ".redgreen")
	if err := os.MkdirAll(rg, 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := sarif.Write([]finding.Finding{{
		Tool: "other", RuleID: "r1", Severity: finding.SeverityInfo,
		Location: finding.Location{Path: "x", StartLine: 1},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rg, "findings.sarif"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	s := newToolServer(t, root, false, false)
	resp := callTool(t, s, "redgreen_prove", `{"dir":"`+dir+`"}`)
	res := resp["result"].(map[string]any)
	if res["isError"] == true {
		t.Fatalf("prove failed: %v", res)
	}
	sc := res["structuredContent"].(map[string]any)
	// no oracle supports this finding, so it stays inconclusive
	if sc["inconclusive"] != float64(1) {
		t.Fatalf("inconclusive: %v", sc["inconclusive"])
	}
	if _, err := os.Stat(filepath.Join(rg, "proofs.json")); err != nil {
		t.Fatal(err)
	}
}

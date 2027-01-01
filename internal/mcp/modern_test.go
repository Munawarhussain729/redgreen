package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const modernMeta = `{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
	`"io.modelcontextprotocol/clientCapabilities":{}}`

func requestWithParams(id, method, params string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":` + params + "}\n"
}

func errorOf(t *testing.T, resp map[string]any) map[string]any {
	t.Helper()
	e, ok := resp["error"].(map[string]any)
	if !ok {
		t.Fatalf("no error: %v", resp)
	}
	return e
}

func resultOf(t *testing.T, resp map[string]any) map[string]any {
	t.Helper()
	r, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", resp)
	}
	return r
}

func TestDiscover(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	resps := serve(t, s, requestWithParams("1", "server/discover", `{"_meta":`+modernMeta+`}`))
	res := resultOf(t, resps[0])
	if res["resultType"] != "complete" {
		t.Fatalf("resultType: %v", res["resultType"])
	}
	versions, _ := res["supportedVersions"].([]any)
	if len(versions) == 0 || versions[0] != "2026-07-28" {
		t.Fatalf("supportedVersions: %v", res["supportedVersions"])
	}
	caps, _ := res["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok {
		t.Fatalf("capabilities: %v", res["capabilities"])
	}
	meta, _ := res["_meta"].(map[string]any)
	info, _ := meta["io.modelcontextprotocol/serverInfo"].(map[string]any)
	if info["name"] != "redgreen" {
		t.Fatalf("serverInfo: %v", res["_meta"])
	}
}

func TestDiscoverWithoutMeta(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	resps := serve(t, s, request("1", "server/discover", ""))
	if resultOf(t, resps[0])["resultType"] != "complete" {
		t.Fatalf("discover probe: %v", resps[0])
	}
}

func TestModernRequestNeedsNoInitialize(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	s.Register(echoTool("redgreen_scan"))
	resps := serve(t, s, requestWithParams("1", "tools/list", `{"_meta":`+modernMeta+`}`))
	res := resultOf(t, resps[0])
	if res["resultType"] != "complete" {
		t.Fatalf("resultType: %v", res["resultType"])
	}
	if res["ttlMs"] == nil || res["cacheScope"] == nil {
		t.Fatalf("cache hints missing: %v", res)
	}
	if tools, _ := res["tools"].([]any); len(tools) != 1 {
		t.Fatalf("tools: %v", res["tools"])
	}
}

func TestModernRequestMissingCapabilities(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	params := `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
	resps := serve(t, s, requestWithParams("1", "tools/list", params))
	if code := errorOf(t, resps[0])["code"]; code != float64(codeInvalidParams) {
		t.Fatalf("code: %v", code)
	}
}

func TestUnsupportedProtocolVersion(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	params := `{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01",` +
		`"io.modelcontextprotocol/clientCapabilities":{}}}`
	resps := serve(t, s, requestWithParams("1", "tools/list", params))
	e := errorOf(t, resps[0])
	if e["code"] != float64(-32022) {
		t.Fatalf("code: %v", e["code"])
	}
	data, _ := e["data"].(map[string]any)
	supported, _ := data["supported"].([]any)
	if data["requested"] != "1900-01-01" || len(supported) == 0 || supported[0] != "2026-07-28" {
		t.Fatalf("data: %v", data)
	}
}

func TestLegacyVersionInMetaIsServed(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	meta := `{"io.modelcontextprotocol/protocolVersion":"2025-06-18",` +
		`"io.modelcontextprotocol/clientCapabilities":{}}`
	resps := serve(t, s, requestWithParams("1", "tools/list", `{"_meta":`+meta+`}`))
	if resultOf(t, resps[0])["resultType"] != "complete" {
		t.Fatalf("legacy version in _meta: %v", resps[0])
	}
}

func TestToolListAnnotationsAndOutputSchema(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	s.Register(Tool{
		Name:         "scan",
		Description:  "d",
		Annotations:  Annotations{ReadOnly: false, Destructive: false, Idempotent: true, OpenWorld: true},
		OutputSchema: map[string]any{"type": "object"},
		Run: func(context.Context, string, json.RawMessage) (Result, error) {
			return Result{}, nil
		},
	})
	resps := serve(t, s, request("1", "tools/list", ""))
	tools := resultOf(t, resps[0])["tools"].([]any)
	tool := tools[0].(map[string]any)
	ann, _ := tool["annotations"].(map[string]any)
	want := map[string]bool{
		"readOnlyHint":    false,
		"destructiveHint": false,
		"idempotentHint":  true,
		"openWorldHint":   true,
	}
	if len(ann) != len(want) {
		t.Fatalf("annotations: %v", ann)
	}
	for k, v := range want {
		if ann[k] != v {
			t.Fatalf("annotations[%s] = %v, want %v", k, ann[k], v)
		}
	}
	if schema, _ := tool["outputSchema"].(map[string]any); schema["type"] != "object" {
		t.Fatalf("outputSchema: %v", tool["outputSchema"])
	}
}

func TestToolListOmitsOutputSchemaWhenUnset(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	s.Register(echoTool("redgreen_x"))
	resps := serve(t, s, request("1", "tools/list", ""))
	tool := resultOf(t, resps[0])["tools"].([]any)[0].(map[string]any)
	if _, ok := tool["outputSchema"]; ok {
		t.Fatalf("outputSchema should be omitted: %v", tool)
	}
	if !strings.Contains(tool["name"].(string), "redgreen_x") {
		t.Fatalf("tool: %v", tool)
	}
}

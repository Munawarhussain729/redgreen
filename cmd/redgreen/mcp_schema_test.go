package main

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// listedTools returns the tools/list entries keyed by name.
func listedTools(t *testing.T, allowTriage, allowVerify bool) map[string]map[string]any {
	t.Helper()
	s := newToolServer(t, t.TempDir(), allowTriage, allowVerify)
	resps := serveMCP(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`+"\n")
	res, ok := resps[0]["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", resps[0])
	}
	out := map[string]map[string]any{}
	for _, raw := range res["tools"].([]any) {
		tool := raw.(map[string]any)
		out[tool["name"].(string)] = tool
	}
	return out
}

func TestMCPToolAnnotations(t *testing.T) {
	// readOnly, destructive, idempotent, openWorld. Scan, prove, lock and
	// report write only their own .redgreen files. Verify and check run
	// project shell scripts, so they are destructive and may reach the
	// network. Triage sends finding details to an outside provider.
	want := map[string][4]bool{
		"redgreen_scan":   {false, false, true, false},
		"redgreen_prove":  {false, false, true, false},
		"redgreen_lock":   {false, false, true, false},
		"redgreen_report": {false, false, true, false},
		"redgreen_verify": {false, true, false, true},
		"redgreen_check":  {false, true, false, true},
		"redgreen_triage": {false, false, false, true},
	}
	tools := listedTools(t, true, true)
	if len(tools) != len(want) {
		t.Fatalf("tools: %d, want %d", len(tools), len(want))
	}
	for name, w := range want {
		tool, ok := tools[name]
		if !ok {
			t.Fatalf("missing tool %s", name)
		}
		ann, ok := tool["annotations"].(map[string]any)
		if !ok {
			t.Fatalf("%s: no annotations", name)
		}
		keys := []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
		for i, k := range keys {
			v, ok := ann[k].(bool)
			if !ok {
				t.Fatalf("%s: %s missing or not a bool: %v", name, k, ann)
			}
			if v != w[i] {
				t.Fatalf("%s: %s = %v, want %v", name, k, v, w[i])
			}
		}
	}
}

// jsonFieldNames lists the JSON property names of a struct's top-level fields.
func jsonFieldNames(v any) []string {
	typ := reflect.TypeOf(v)
	var names []string
	for i := 0; i < typ.NumField(); i++ {
		name := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if name != "" && name != "-" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func schemaPropertyNames(t *testing.T, tool map[string]any) []string {
	t.Helper()
	schema, ok := tool["outputSchema"].(map[string]any)
	if !ok {
		t.Fatalf("no outputSchema: %v", tool)
	}
	if schema["type"] != "object" {
		t.Fatalf("outputSchema type: %v", schema["type"])
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("outputSchema properties: %v", schema)
	}
	var names []string
	for k := range props {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func TestMCPOutputSchemasMatchStructuredOutput(t *testing.T) {
	tools := listedTools(t, true, true)
	cases := map[string]any{
		"redgreen_scan":   scanSummary{},
		"redgreen_prove":  proveSummary{},
		"redgreen_lock":   lockSummary{},
		"redgreen_verify": lockSummary{},
		"redgreen_report": reportSummary{},
		"redgreen_check":  checkSummary{},
		"redgreen_triage": triageSummary{},
	}
	for name, v := range cases {
		tool := tools[name]
		if got, want := schemaPropertyNames(t, tool), jsonFieldNames(v); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s outputSchema properties %v, structured fields %v", name, got, want)
		}
	}
}

func TestMCPOutputSchemaRequiredFieldsAreEmitted(t *testing.T) {
	// A required property must never be dropped by omitempty, or a
	// conforming client would reject the structured result.
	tools := listedTools(t, true, true)
	for name, tool := range tools {
		schema := tool["outputSchema"].(map[string]any)
		req, _ := schema["required"].([]any)
		for _, r := range req {
			if _, ok := schema["properties"].(map[string]any)[r.(string)]; !ok {
				t.Fatalf("%s: required %q is not a property", name, r)
			}
		}
	}
}

func TestMCPStructuredOutputMatchesSchema(t *testing.T) {
	dir, _ := writeScanWithProofs(t, "inconclusive")
	s := newToolServer(t, dir, false, false)
	resp := callTool(t, s, "redgreen_report", `{"dir":"`+dir+`"}`)
	res := resp["result"].(map[string]any)
	sc, ok := res["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("structuredContent: %v", res)
	}
	tools := listedTools(t, false, false)
	props := map[string]bool{}
	for _, p := range schemaPropertyNames(t, tools["redgreen_report"]) {
		props[p] = true
	}
	for k := range sc {
		if !props[k] {
			t.Fatalf("structured key %q not in outputSchema", k)
		}
	}
}

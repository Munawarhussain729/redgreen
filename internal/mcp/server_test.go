package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestServer(t *testing.T, root string) *Server {
	t.Helper()
	s, err := NewServer("redgreen", "test", root)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// serve feeds newline-delimited input through the server and decodes
// every response line into a generic map.
func serve(t *testing.T, s *Server, input string) []map[string]any {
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

func request(id string, method, params string) string {
	if params == "" {
		params = "{}"
	}
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":` + params + "}\n"
}

func echoTool(name string) Tool {
	return Tool{
		Name:        name,
		Description: "echo the resolved dir",
		Run: func(_ context.Context, dir string, _ json.RawMessage) (Result, error) {
			return Result{Text: "dir " + dir, Structured: map[string]any{"dir": dir}}, nil
		},
	}
}

func TestInitialize(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	resps := serve(t, s, request("1", "initialize",
		`{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"0"},"capabilities":{}}`))
	if len(resps) != 1 {
		t.Fatalf("responses: %d", len(resps))
	}
	res, ok := resps[0]["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", resps[0])
	}
	if res["protocolVersion"] != "2025-03-26" {
		t.Fatalf("protocolVersion: %v", res["protocolVersion"])
	}
	info, ok := res["serverInfo"].(map[string]any)
	if !ok || info["name"] != "redgreen" {
		t.Fatalf("serverInfo: %v", res["serverInfo"])
	}
}

func TestInitializeUnknownVersion(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	resps := serve(t, s, request("1", "initialize", `{"protocolVersion":"1999-01-01"}`))
	res := resps[0]["result"].(map[string]any)
	if res["protocolVersion"] != legacyVersion {
		t.Fatalf("protocolVersion: %v", res["protocolVersion"])
	}
}

func TestPing(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	resps := serve(t, s, request("1", "ping", ""))
	if len(resps) != 1 {
		t.Fatalf("responses: %d", len(resps))
	}
	res, ok := resps[0]["result"].(map[string]any)
	if !ok || res["resultType"] != "complete" {
		t.Fatalf("ping result: %v", resps[0]["result"])
	}
}

func TestServeRequestLineSizeLimit(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	base := request("1", "ping", "")
	exact := strings.TrimSuffix(base, "\n") + strings.Repeat(" ", maxRequestLineSize-len(strings.TrimSuffix(base, "\n"))) + "\n"
	resps := serve(t, s, exact)
	if len(resps) != 1 || resps[0]["result"] == nil {
		t.Fatalf("exact limit response: %v", resps)
	}
	over := strings.TrimSuffix(base, "\n") + strings.Repeat(" ", maxRequestLineSize-len(strings.TrimSuffix(base, "\n"))+1) + "\n"
	resps = serve(t, s, over+request("2", "ping", ""))
	if len(resps) != 2 {
		t.Fatalf("responses after oversized line: %v", resps)
	}
	errObj, ok := resps[0]["error"].(map[string]any)
	if !ok || !strings.Contains(errObj["message"].(string), "4194304 bytes") {
		t.Fatalf("oversized response: %v", resps[0])
	}
	if resps[1]["id"] != float64(2) || resps[1]["result"] == nil {
		t.Fatalf("following request response: %v", resps[1])
	}
}

func TestNotificationsGetNoAnswer(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	input := `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}` + "\n" +
		request("1", "ping", "")
	resps := serve(t, s, input)
	if len(resps) != 1 {
		t.Fatalf("responses: %d", len(resps))
	}
}

func TestUnknownMethod(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	resps := serve(t, s, request("7", "bogus/method", ""))
	if len(resps) != 1 {
		t.Fatalf("responses: %d", len(resps))
	}
	e, ok := resps[0]["error"].(map[string]any)
	if !ok || e["code"] != float64(codeMethodNotFound) {
		t.Fatalf("error: %v", resps[0])
	}
	if resps[0]["id"] != float64(7) {
		t.Fatalf("id: %v", resps[0]["id"])
	}
}

func TestParseError(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	resps := serve(t, s, "this is not json\n")
	if len(resps) != 1 {
		t.Fatalf("responses: %d", len(resps))
	}
	e, ok := resps[0]["error"].(map[string]any)
	if !ok || e["code"] != float64(codeParse) {
		t.Fatalf("error: %v", resps[0])
	}
	if resps[0]["id"] != nil {
		t.Fatalf("id should be null: %v", resps[0]["id"])
	}
}

func TestToolsList(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	s.Register(echoTool("redgreen_scan"))
	s.Register(echoTool("redgreen_prove"))
	resps := serve(t, s, request("1", "tools/list", ""))
	res := resps[0]["result"].(map[string]any)
	tools, ok := res["tools"].([]any)
	if !ok || len(tools) != 2 {
		t.Fatalf("tools: %v", res["tools"])
	}
	first := tools[0].(map[string]any)
	if first["name"] != "redgreen_scan" {
		t.Fatalf("first tool: %v", first["name"])
	}
	schema, ok := first["inputSchema"].(map[string]any)
	if !ok || schema["type"] != "object" {
		t.Fatalf("inputSchema: %v", first["inputSchema"])
	}
}

func TestToolsCall(t *testing.T) {
	root := t.TempDir()
	s := newTestServer(t, root)
	s.Register(echoTool("redgreen_scan"))
	resps := serve(t, s, request(`"id-1"`, "tools/call",
		`{"name":"redgreen_scan","arguments":{"dir":"`+root+`"}}`))
	if len(resps) != 1 {
		t.Fatalf("responses: %d", len(resps))
	}
	res := resps[0]["result"].(map[string]any)
	content := res["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	if !strings.HasPrefix(text, "dir ") {
		t.Fatalf("text: %q", text)
	}
	if _, ok := res["structuredContent"].(map[string]any); !ok {
		t.Fatalf("structuredContent: %v", res["structuredContent"])
	}
	if res["isError"] == true {
		t.Fatalf("unexpected isError: %v", res)
	}
}

func TestToolsCallUnknownTool(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	resps := serve(t, s, request("1", "tools/call", `{"name":"nope","arguments":{"dir":"."}}`))
	e, ok := resps[0]["error"].(map[string]any)
	if !ok || e["code"] != float64(codeInvalidParams) {
		t.Fatalf("error: %v", resps[0])
	}
}

func TestToolsCallMissingDir(t *testing.T) {
	s := newTestServer(t, t.TempDir())
	s.Register(echoTool("redgreen_scan"))
	resps := serve(t, s, request("1", "tools/call", `{"name":"redgreen_scan","arguments":{}}`))
	e, ok := resps[0]["error"].(map[string]any)
	if !ok || e["code"] != float64(codeInvalidParams) {
		t.Fatalf("error: %v", resps[0])
	}
}

func TestToolsCallDirOutsideRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	sibling := filepath.Join(base, "sibling")
	for _, d := range []string{root, sibling} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s := newTestServer(t, root)
	s.Register(echoTool("redgreen_scan"))
	for _, dir := range []string{
		root + "/../sibling",
		sibling,
	} {
		resps := serve(t, s, request("1", "tools/call",
			`{"name":"redgreen_scan","arguments":{"dir":"`+dir+`"}}`))
		res := resps[0]["result"].(map[string]any)
		if res["isError"] != true {
			t.Fatalf("dir %q should be refused: %v", dir, res)
		}
		text := res["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(text, "outside the server root") {
			t.Fatalf("dir %q error: %q", dir, text)
		}
	}
}

func TestToolsCallDirSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{root, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	s := newTestServer(t, root)
	s.Register(echoTool("redgreen_scan"))
	resps := serve(t, s, request("1", "tools/call",
		`{"name":"redgreen_scan","arguments":{"dir":"`+link+`"}}`))
	res := resps[0]["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("symlinked dir should be refused: %v", res)
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "outside the server root") {
		t.Fatalf("error: %q", text)
	}
}

func TestRelativeDirResolvesAgainstRoot(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	wantSub, err := filepath.EvalSymlinks(sub)
	if err != nil {
		t.Fatal(err)
	}
	wantRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	var mu sync.Mutex
	s := newTestServer(t, root)
	s.Register(Tool{
		Name: "echo",
		Run: func(_ context.Context, dir string, _ json.RawMessage) (Result, error) {
			mu.Lock()
			got = append(got, dir)
			mu.Unlock()
			return Result{Text: "ok"}, nil
		},
	})
	input := request("1", "tools/call", `{"name":"echo","arguments":{"dir":"sub"}}`) +
		request("2", "tools/call", `{"name":"echo","arguments":{"dir":"."}}`)
	resps := serve(t, s, input)
	if len(resps) != 2 {
		t.Fatalf("responses: %d", len(resps))
	}
	want := []string{wantSub, wantRoot}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("resolved dirs: %v, want %v", got, want)
	}
}

func TestMissingDirRejected(t *testing.T) {
	root := t.TempDir()
	s := newTestServer(t, root)
	s.Register(echoTool("redgreen_scan"))
	resps := serve(t, s, request("1", "tools/call",
		`{"name":"redgreen_scan","arguments":{"dir":"`+filepath.Join(root, "nope")+`"}}`))
	res := resps[0]["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("missing dir should be refused: %v", res)
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "no such file") {
		t.Fatalf("error: %q", text)
	}
}

func TestSameDirCallsSerialize(t *testing.T) {
	root := t.TempDir()
	s := newTestServer(t, root)
	var mu sync.Mutex
	var events []string
	s.Register(Tool{
		Name: "poke",
		Run: func(_ context.Context, _ string, _ json.RawMessage) (Result, error) {
			mu.Lock()
			events = append(events, "start")
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			events = append(events, "end")
			mu.Unlock()
			return Result{Text: "ok"}, nil
		},
	})
	input := request("1", "tools/call", `{"name":"poke","arguments":{"dir":"`+root+`"}}`) +
		request("2", "tools/call", `{"name":"poke","arguments":{"dir":"`+root+`"}}`)
	resps := serve(t, s, input)
	if len(resps) != 2 {
		t.Fatalf("responses: %d", len(resps))
	}
	if !slices.Equal(events, []string{"start", "end", "start", "end"}) {
		t.Fatalf("calls on one dir were not serialized: %v", events)
	}
}

func TestDifferentDirsRunInParallel(t *testing.T) {
	base := t.TempDir()
	dirA := filepath.Join(base, "a")
	dirB := filepath.Join(base, "b")
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s := newTestServer(t, base)
	started := make(chan string, 2)
	release := make(chan struct{})
	s.Register(Tool{
		Name: "block",
		Run: func(ctx context.Context, dir string, _ json.RawMessage) (Result, error) {
			started <- dir
			select {
			case <-release:
				return Result{Text: "ok"}, nil
			case <-ctx.Done():
				return Result{}, ctx.Err()
			}
		},
	})

	// If both tools started before either finished, the runs overlapped.
	var parallel atomic.Int32
	go func() {
		<-started
		parallel.Add(1)
		select {
		case <-started:
			parallel.Add(1)
		case <-time.After(3 * time.Second):
		}
		close(release)
	}()

	input := request("1", "tools/call", `{"name":"block","arguments":{"dir":"`+dirA+`"}}`) +
		request("2", "tools/call", `{"name":"block","arguments":{"dir":"`+dirB+`"}}`)
	resps := serve(t, s, input)
	if len(resps) != 2 {
		t.Fatalf("responses: %d", len(resps))
	}
	if parallel.Load() != 2 {
		t.Fatal("tools on different dirs did not run in parallel")
	}
}

func TestCancelRunningTool(t *testing.T) {
	root := t.TempDir()
	s := newTestServer(t, root)
	s.Register(Tool{
		Name: "slow",
		Run: func(ctx context.Context, dir string, _ json.RawMessage) (Result, error) {
			<-ctx.Done()
			return Result{}, ctx.Err()
		},
	})
	input := request("1", "tools/call", `{"name":"slow","arguments":{"dir":"`+root+`"}}`) +
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}` + "\n"
	resps := serve(t, s, input)
	if len(resps) != 1 {
		t.Fatalf("responses: %d", len(resps))
	}
	res := resps[0]["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("cancelled call should come back as isError: %v", res)
	}
}

func TestServeWaitsForCancelledTool(t *testing.T) {
	root := t.TempDir()
	s := newTestServer(t, root)
	started := make(chan struct{})
	cancelled := make(chan struct{})
	cleanup := make(chan struct{})
	finished := make(chan struct{})
	var release sync.Once
	defer release.Do(func() { close(cleanup) })
	s.Register(Tool{
		Name: "slow",
		Run: func(ctx context.Context, _ string, _ json.RawMessage) (Result, error) {
			close(started)
			<-ctx.Done()
			close(cancelled)
			// Model a tool performing cleanup after cancellation.
			<-cleanup
			close(finished)
			return Result{}, ctx.Err()
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in, writer := io.Pipe()
	defer in.Close()
	defer writer.Close()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, in, &out) }()
	params, err := json.Marshal(map[string]any{"name": "slow", "arguments": map[string]string{"dir": root}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(writer, request("1", "tools/call", string(params))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("tool did not start")
	}
	cancel()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("tool did not observe cancellation")
	}
	select {
	case err := <-done:
		t.Fatalf("Serve returned before tool cleanup: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	release.Do(func() { close(cleanup) })
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Serve returned %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after tool cleanup")
	}
	select {
	case <-finished:
	default:
		t.Fatal("tool had not finished when Serve returned")
	}
	if !strings.Contains(out.String(), `"isError":true`) {
		t.Fatalf("cancelled tool response missing: %s", out.String())
	}
}

func TestToolErrorIsResultNotCrash(t *testing.T) {
	root := t.TempDir()
	s := newTestServer(t, root)
	s.Register(Tool{
		Name: "boom",
		Run: func(_ context.Context, _ string, _ json.RawMessage) (Result, error) {
			return Result{}, os.ErrNotExist
		},
	})
	resps := serve(t, s, request("1", "tools/call",
		`{"name":"boom","arguments":{"dir":"`+root+`"}}`))
	res := resps[0]["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("tool error should be an isError result: %v", res)
	}
}

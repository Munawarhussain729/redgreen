package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// fakeDocker records every docker invocation and answers the probe run with
// a scripted result, so orchestration is tested without a daemon.
type fakeDocker struct {
	calls    [][]string
	probeOut []byte
	probeErr error
}

func (f *fakeDocker) Output(_ context.Context, args []string) ([]byte, error) {
	f.calls = append(f.calls, args)
	if hasArg(args, "/probe/probe.js") {
		return f.probeOut, f.probeErr
	}
	return nil, nil
}

func (f *fakeDocker) has(sub ...string) bool {
	for _, c := range f.calls {
		if containsAll(c, sub) {
			return true
		}
	}
	return false
}

func containsAll(args []string, sub []string) bool {
	joined := " " + strings.Join(args, " ") + " "
	for _, s := range sub {
		if !strings.Contains(joined, " "+s+" ") {
			return false
		}
	}
	return true
}

func expressProject(t *testing.T, route string) string {
	t.Helper()
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())
	dir := t.TempDir()
	files := map[string]string{
		"package.json":      `{"dependencies":{"express":"4.21.2"}}`,
		"package-lock.json": `{}`,
		"server.js":         "const app = require('express')();\n" + route + "\napp.listen(3000);\n",
	}
	for rel, body := range files {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func installedStage(t *testing.T, dir string) {
	t.Helper()
	base, err := sandboxBase(dir)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(base, "app")
	if err := CopyTree(dir, stage); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stage, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func confirmedProbe(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(probeResult{
		Ready:  true,
		Before: Response{Status: 200, Body: `{"id":1}`},
		Write:  Response{Status: 204},
		After:  Response{Status: 404, Body: `{"error":"gone"}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRunConfirmsAcceptedWriteAndCleansUp(t *testing.T) {
	dir := expressProject(t, `app.delete("/items/:id", (req, res) => res.sendStatus(204));`)
	installedStage(t, dir)
	fd := &fakeDocker{probeOut: confirmedProbe(t)}
	targets := []Target{{FindingID: "f1", Path: "server.js", Line: 2, RuleID: "redgreen.auth.express-write-without-check"}}

	outs, err := Run(context.Background(), dir, fd, targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(outs) != 1 || outs[0].Verdict != proof.VerdictConfirmed {
		t.Fatalf("outcomes = %+v", outs)
	}
	if outs[0].Method != "DELETE" || outs[0].Route != "/items/1" {
		t.Fatalf("route = %s %s", outs[0].Method, outs[0].Route)
	}
	net := networkName(t, fd)
	if !fd.has("network", "rm", net) {
		t.Fatalf("network %s not removed", net)
	}
	if !fd.has("rm", "-f", net+"-app") {
		t.Fatalf("app container not removed")
	}
	if !fd.has("rm", "-f", net+"-probe") {
		t.Fatalf("probe container not removed")
	}
}

func TestRunCleansUpEvenWhenProbeFails(t *testing.T) {
	dir := expressProject(t, `app.post("/orders", h);`)
	installedStage(t, dir)
	fd := &fakeDocker{probeErr: errors.New("docker run: exit 137")}
	targets := []Target{{FindingID: "f2", Path: "server.js", Line: 2}}

	outs, err := Run(context.Background(), dir, fd, targets)
	if err != nil {
		t.Fatal(err)
	}
	if outs[0].Verdict != proof.VerdictInconclusive {
		t.Fatalf("verdict = %s", outs[0].Verdict)
	}
	net := networkName(t, fd)
	if !fd.has("network", "rm", net) || !fd.has("rm", "-f", net+"-app") {
		t.Fatalf("cleanup skipped after failure: %v", fd.calls)
	}
}

func TestRunRequiresInstallFirst(t *testing.T) {
	dir := expressProject(t, `app.post("/orders", h);`)
	_, err := Run(context.Background(), dir, &fakeDocker{}, []Target{{Path: "server.js", Line: 2}})
	if err == nil || !strings.Contains(err.Error(), "sandbox install") {
		t.Fatalf("err = %v, want a hint to run sandbox install", err)
	}
}

func TestRunInconclusiveForUnparsedRoute(t *testing.T) {
	dir := expressProject(t, `app.post(/^\/x/, h);`)
	installedStage(t, dir)
	fd := &fakeDocker{}
	outs, err := Run(context.Background(), dir, fd, []Target{{FindingID: "f3", Path: "server.js", Line: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if outs[0].Verdict != proof.VerdictInconclusive || len(fd.calls) != 0 {
		t.Fatalf("unparsed route must not touch docker: %+v calls=%d", outs[0], len(fd.calls))
	}
}

func TestRunRefusesNonExpressProject(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"next":"14"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	installedStage(t, dir)
	_, err := Run(context.Background(), dir, &fakeDocker{}, []Target{{Path: "app/x/route.ts", Line: 1}})
	if err == nil || !strings.Contains(err.Error(), "only Express") {
		t.Fatalf("err = %v", err)
	}
}

func TestInstallIgnoresScriptsAndCopiesOnlySource(t *testing.T) {
	dir := expressProject(t, `app.get("/", h);`)
	fd := &fakeDocker{}
	if err := Install(context.Background(), dir, fd); err != nil {
		t.Fatal(err)
	}
	if !fd.has("npm", "ci", "--ignore-scripts") {
		t.Fatalf("install did not disable scripts: %v", fd.calls)
	}
	base, err := sandboxBase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(base, "app", "server.js")); err != nil {
		t.Fatalf("source not staged: %v", err)
	}
}

func TestStagingStaysOutOfProjectRedgreen(t *testing.T) {
	dir := expressProject(t, `app.get("/", h);`)
	base, err := sandboxBase(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(base, filepath.Join(dir, ".redgreen")) {
		t.Fatalf("staging %s is inside the project's .redgreen", base)
	}
}

func TestProbeHostIsHardcodedToSandboxedApp(t *testing.T) {
	if !strings.Contains(probeJS, `const HOST = "app"`) {
		t.Fatal("probe must target only the app alias")
	}
	if strings.Contains(probeJS, "process.env") {
		t.Fatal("probe must not read environment")
	}
}

func networkName(t *testing.T, fd *fakeDocker) string {
	t.Helper()
	for _, c := range fd.calls {
		if len(c) >= 3 && c[0] == "network" && c[1] == "create" {
			return c[len(c)-1]
		}
	}
	t.Fatal("no network create call")
	return ""
}

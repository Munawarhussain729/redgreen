package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// liveServer has three write routes. DELETE /items/:id is accepted with no
// credentials and changes state. POST /notes is accepted but changes nothing
// visible. DELETE /admin/users/:id asks for an Authorization header.
const liveServer = `const express = require("express");
const app = express();
const items = { 1: { id: 1, name: "seed" } };
const notes = [];
const users = { 1: "root" };
const requireAuth = (req, res, next) => (req.headers.authorization ? next() : res.sendStatus(401));
app.get("/", (req, res) => res.send("ok"));
app.get("/items/:id", (req, res) => (items[req.params.id] ? res.json(items[req.params.id]) : res.sendStatus(404)));
app.delete("/items/:id", (req, res) => { delete items[req.params.id]; res.sendStatus(204); });
app.get("/notes", (req, res) => res.json(notes));
app.post("/notes", (req, res) => res.sendStatus(201));
app.get("/admin/users/:id", (req, res) => res.json(users[req.params.id] || null));
app.delete("/admin/users/:id", requireAuth, (req, res) => { delete users[req.params.id]; res.sendStatus(204); });
app.listen(3000);
`

// TestLiveSandbox needs Docker, network access for npm, and the node image.
// It runs only when REDGREEN_LIVE_SANDBOX=1.
func TestLiveSandbox(t *testing.T) {
	if os.Getenv("REDGREEN_LIVE_SANDBOX") != "1" {
		t.Skip("set REDGREEN_LIVE_SANDBOX=1 to run against Docker")
	}
	dir := t.TempDir()
	pkg := `{"name":"fixture","version":"1.0.0","private":true,"dependencies":{"express":"4.21.2"}}`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.js"), []byte(liveServer), 0o644); err != nil {
		t.Fatal(err)
	}
	d := NewDocker()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	if err := Install(ctx, dir, d); err != nil {
		t.Fatalf("install: %v", err)
	}
	targets := []Target{
		{FindingID: "items", Path: "server.js", Line: lineOf(t, liveServer, `app.delete("/items/`)},
		{FindingID: "notes", Path: "server.js", Line: lineOf(t, liveServer, `app.post("/notes"`)},
		{FindingID: "admin", Path: "server.js", Line: lineOf(t, liveServer, `app.delete("/admin/`)},
	}
	outs, err := Run(ctx, dir, d, targets)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	want := map[string]proof.Verdict{
		"items": proof.VerdictConfirmed,
		"notes": proof.VerdictInconclusive,
		"admin": proof.VerdictInconclusive,
	}
	for _, o := range outs {
		t.Logf("%s %s %s -> %s: %s", o.FindingID, o.Method, o.Route, o.Verdict, o.Evidence)
		if o.Verdict != want[o.FindingID] {
			t.Errorf("%s: verdict %s, want %s", o.FindingID, o.Verdict, want[o.FindingID])
		}
	}
	if !strings.Contains(outs[2].Evidence, "rejected with 401") {
		t.Errorf("admin evidence = %q, want a 401 rejection", outs[2].Evidence)
	}

	left, err := d.Output(ctx, []string{"ps", "-aq", "--filter", "name=redgreen-sbx-"})
	if err != nil {
		t.Fatalf("docker ps: %v", err)
	}
	if strings.TrimSpace(string(left)) != "" {
		t.Errorf("sandbox containers left behind: %s", left)
	}
}

func lineOf(t *testing.T, src, needle string) int {
	t.Helper()
	for i, l := range strings.Split(src, "\n") {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	t.Fatalf("%q not in fixture", needle)
	return 0
}

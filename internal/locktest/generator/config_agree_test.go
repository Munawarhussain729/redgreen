package generator

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func TestConfigAgreesWithOracle(t *testing.T) {
	cases := []struct {
		name    string
		file    string
		content string
		tool    string
		rule    string
		setup   func(dir string) error
	}{
		{
			name:    "dockerfile root user",
			file:    "Dockerfile",
			content: "FROM alpine:3.20\r\n# comment\r\nUSER root\r\n",
			tool:    "checkov", rule: "CKV_DOCKER_3",
		},
		{
			name:    "dockerfile root user with group and continuation",
			file:    "Dockerfile",
			content: "FROM alpine:3.20\nRUN echo hi \\\n  && echo bye\nUSER 0:0\n",
			tool:    "opengrep", rule: "dockerfile.security.last-user-is-root.last-user-is-root",
		},
		{
			name:    "dockerfile non-root user",
			file:    "Dockerfile.prod",
			content: "FROM alpine:3.20\nUSER app\n",
			tool:    "trivy", rule: "DS002",
		},
		{
			name:    "dockerfile no user inconclusive",
			file:    "Dockerfile",
			content: "FROM golang:1.23 AS build\nUSER root\nFROM alpine:3.20\nRUN echo hi\n",
			tool:    "checkov", rule: "CKV_DOCKER_3",
		},
		{
			name:    "dockerfile healthcheck none",
			file:    "Dockerfile",
			content: "FROM alpine:3.20\nHEALTHCHECK NONE\n",
			tool:    "checkov", rule: "CKV_DOCKER_2",
		},
		{
			name:    "dockerfile healthcheck present",
			file:    "Dockerfile",
			content: "from alpine:3.20\nhealthcheck --interval=30s \\\n  CMD curl -f http://localhost/\n",
			tool:    "trivy", rule: "DS026",
		},
		{
			name:    "workflow write-all quoted inline comment",
			file:    ".github/workflows/ci.yml",
			content: "name: ci\non: push\npermissions: \"write-all\" # nope\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
			tool:    "checkov", rule: "CKV2_GHA_1",
		},
		{
			name:    "workflow missing top-level permissions",
			file:    ".github/workflows/ci.yml",
			content: "name: ci\non: push\njobs:\n  build:\n    permissions:\n      contents: read\n  deploy:\n    runs-on: ubuntu-latest\n",
			tool:    "checkov", rule: "CKV2_GHA_1",
		},
		{
			name:    "workflow scoped top-level permissions",
			file:    ".github/workflows/ci.yml",
			content: "name: ci\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
			tool:    "checkov", rule: "CKV2_GHA_1",
		},
		{
			name:    "workflow nested keys not confused",
			file:    ".github/workflows/reusable.yaml",
			content: "name: reusable\non:\n  workflow_call:\n    inputs:\n      x:\n        type: string\njobs:\n  test:\n    runs-on: ubuntu-latest\n",
			tool:    "checkov", rule: "CKV2_GHA_1",
		},
		{
			name:    "renamed dockerfile with same problem stays red",
			file:    "Dockerfile",
			content: "",
			tool:    "checkov", rule: "CKV_DOCKER_3",
			setup: func(dir string) error {
				// original path missing; vulnerable file moved to Dockerfile.prod
				return os.WriteFile(filepath.Join(dir, "Dockerfile.prod"), []byte("FROM alpine:3.20\nUSER root\n"), 0o644)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if strings.Contains(tc.file, "/") {
				if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(tc.file)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if tc.content != "" || tc.setup == nil {
				if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.setup != nil {
				if err := tc.setup(dir); err != nil {
					t.Fatal(err)
				}
			}

			f := finding.Finding{ID: "f-1", Tool: tc.tool, RuleID: tc.rule, Location: finding.Location{Path: tc.file, StartLine: 1}}
			res, err := proof.Oracles()[2].Prove(context.Background(), dir, f) // config oracle
			if err != nil {
				t.Fatal(err)
			}
			if res.Oracle != "config" {
				// find config oracle explicitly
				for _, o := range proof.Oracles() {
					if o.Name() == "config" {
						res, err = o.Prove(context.Background(), dir, f)
						if err != nil {
							t.Fatal(err)
						}
						break
					}
				}
			}
			if res.Verdict != proof.VerdictConfirmed {
				// Inconclusive/refuted: generator should not be required; but still
				// assert no reproducer means we can't lock.
				if res.Verdict == proof.VerdictInconclusive || res.Verdict == proof.VerdictRefuted {
					if res.Reproducer != nil {
						t.Fatalf("unexpected reproducer for %s: %+v", res.Verdict, res.Reproducer)
					}
					// also verify a script based on the same kind would not be produced;
					// nothing to run.
					return
				}
			}
			if res.Reproducer == nil {
				t.Fatalf("confirmed result missing reproducer: %+v", res)
			}

			test, err := New().Generate(context.Background(), dir, f, res)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			script := filepath.Join(dir, "lock.sh")
			if err := os.WriteFile(script, test.Content, 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", script)
			cmd.Dir = dir
			out, runErr := cmd.CombinedOutput()
			scriptRed := runErr != nil

			oracleRed := res.Verdict == proof.VerdictConfirmed
			if scriptRed != oracleRed {
				t.Fatalf("oracle verdict=%s scriptRed=%v out=%s", res.Verdict, scriptRed, string(out))
			}
		})
	}
}

func TestConfigGeneratorSkipsKnownOtherVulnerableFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM alpine:3.20\nUSER root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile.prod"), []byte("FROM alpine:3.20\nUSER root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := finding.Finding{ID: "f-1", Tool: "checkov", RuleID: "CKV_DOCKER_3", Location: finding.Location{Path: "Dockerfile", StartLine: 1}}
	res, err := proofResultForConfig(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	test, err := New().Generate(context.Background(), dir, f, res)
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "lock.sh")
	if err := os.WriteFile(script, test.Content, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "Dockerfile")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", script)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("expected green after deleting flagged file, got red: %v\n%s", err, out)
	}
}

func proofResultForConfig(dir string, f finding.Finding) (proof.Result, error) {
	for _, o := range proof.Oracles() {
		if o.Name() == "config" {
			return o.Prove(context.Background(), dir, f)
		}
	}
	return proof.Result{}, os.ErrNotExist
}

func TestConfigGeneratorStaysRedForVariableOrEmptyUser(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM alpine:3.20\nUSER root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := finding.Finding{ID: "f-2", Tool: "checkov", RuleID: "CKV_DOCKER_3", Location: finding.Location{Path: "Dockerfile", StartLine: 1}}
	res, err := proofResultForConfig(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	test, err := New().Generate(context.Background(), dir, f, res)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		content string
	}{
		{"variable user", "FROM alpine:3.20\nUSER $APP_USER\n"},
		{"empty user", "FROM alpine:3.20\nUSER \n"},
	} {
		if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(c.content), 0o644); err != nil {
			t.Fatal(err)
		}
		script := filepath.Join(dir, "lock.sh")
		if err := os.WriteFile(script, test.Content, 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", script)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("%s: expected red, got green: %s", c.name, out)
		}
	}
}

// Deleting one of two vulnerable Dockerfiles fixes it, wherever they sit.
func TestConfigDeletedNestedFileIsFixed(t *testing.T) {
	dir := t.TempDir()
	body := []byte("FROM a\nUSER root\n")
	for _, p := range []string{"apps/api/Dockerfile", "apps/web/Dockerfile"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	test, err := New().Generate(context.Background(), dir, finding.Finding{ID: "f"},
		proof.Result{Reproducer: &proof.Reproducer{Kind: "config", Files: map[string]string{
			"kind": "dockerfile-user-root", "path": "apps/web/Dockerfile"}}})
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "t.sh")
	if err := os.WriteFile(script, test.Content, 0o644); err != nil {
		t.Fatal(err)
	}
	red := func() bool {
		cmd := exec.Command("sh", script)
		cmd.Dir = dir
		return cmd.Run() != nil
	}
	web := filepath.Join(dir, "apps/web/Dockerfile")
	if err := os.Rename(web, web+".prod"); err != nil {
		t.Fatal(err)
	}
	if !red() {
		t.Error("green after a rename")
	}
	if err := os.Remove(web + ".prod"); err != nil {
		t.Fatal(err)
	}
	if red() {
		t.Error("red after the file was deleted")
	}
}

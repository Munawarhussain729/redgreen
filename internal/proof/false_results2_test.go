package proof_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

func tokenFinding(path string) finding.Finding {
	return finding.Finding{Tool: "gitleaks", RuleID: "github-pat",
		Location: finding.Location{Path: path, StartLine: 1}}
}

func TestRenamedFileStaysRed(t *testing.T) {
	line := "token = \"" + fakeToken + "\"\n"
	dir := t.TempDir()
	config := filepath.Join(dir, "config.py")
	put(t, config, line)
	// a second, separate copy must not keep this test red once its file is gone
	put(t, filepath.Join(dir, "other.py"), line)
	red := lockTest(t, dir, tokenFinding("config.py"))

	moved := filepath.Join(dir, "moved.py")
	if err := os.Rename(config, moved); err != nil {
		t.Fatal(err)
	}
	if !red() {
		t.Error("green after a rename")
	}
	if err := os.Remove(moved); err != nil {
		t.Fatal(err)
	}
	if red() {
		t.Error("red after the file was deleted")
	}
	if err := os.Mkdir(config, 0o755); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(config, "inner.py"), line)
	if !red() {
		t.Error("green after the path became a directory")
	}
}

func TestContainerPathTestRunsOnHost(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app.py")
	put(t, app, "def h():\n    eval(user_input)\n")
	f := evalFinding()
	f.Location.Path = "/src/app.py"
	red := lockTest(t, dir, f)
	if !red() {
		t.Fatal("green on the vulnerable tree")
	}
}

func TestRotatedSecretStaysRed(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app.py")
	put(t, app, "password = \"Xk9mQ2vLp8Rt4Wz7Nb3c\"\n")
	red := lockTest(t, dir, finding.Finding{Tool: "gitleaks", RuleID: "generic-api-key",
		Location: finding.Location{Path: "app.py", StartLine: 1}})
	put(t, app, "password = \"new.pass.w0rd!\"\n")
	if !red() {
		t.Error("green after swapping one hardcoded password for another")
	}
	put(t, app, "password = os.environ.get(\"DB_PASSWORD\")\n")
	if red() {
		t.Error("red after the fix")
	}
}

func TestContextLineIsNotTheAnchor(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app.py")
	put(t, app, "def handle_request_safely(req):\n    eval(req.data)\n")
	f := finding.Finding{Tool: "opengrep", RuleID: "eval-detected",
		Location:   finding.Location{Path: "app.py", StartLine: 1, EndLine: 2},
		Properties: map[string]string{"snippet": "def handle_request_safely(req):\n    eval(req.data)"}}
	red := lockTest(t, dir, f)
	put(t, app, "def handle_request_safely(req):\n    return None\n")
	if red() {
		t.Error("red after eval was removed")
	}
}

func TestMarkInsideRealKeyIsNotPlaceholder(t *testing.T) {
	for value, want := range map[string]proof.Verdict{
		"AKIA" + "QJASDFW7K2MZ9PLR": proof.VerdictConfirmed,
		"AKIA" + "IOSFODNN7EXAMPLE": proof.VerdictRefuted,
	} {
		dir := t.TempDir()
		put(t, filepath.Join(dir, "app.py"), "aws_key = \""+value+"\"\n")
		res := judge(t, dir, finding.Finding{Tool: "gitleaks", RuleID: "aws-access-token",
			Location: finding.Location{Path: "app.py", StartLine: 1}})
		if res.Verdict != want {
			t.Errorf("%s: %s (%s), want %s", value, res.Verdict, res.Evidence, want)
		}
	}
}

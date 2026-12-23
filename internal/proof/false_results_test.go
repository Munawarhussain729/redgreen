package proof_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest/generator"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

// fakeToken is assembled so scanners do not flag this file.
const fakeToken = "ghp_" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4"

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func judge(t *testing.T, dir string, f finding.Finding) proof.Result {
	t.Helper()
	for _, o := range proof.Oracles() {
		if o.Supports(f) {
			res, err := o.Prove(context.Background(), dir, f)
			if err != nil {
				t.Fatal(err)
			}
			return res
		}
	}
	t.Fatalf("no oracle for %s", f.Tool)
	return proof.Result{}
}

// lockTest generates the lock test for a confirmed finding and returns a
// function reporting whether it is currently red.
func lockTest(t *testing.T, dir string, f finding.Finding) func() bool {
	t.Helper()
	res := judge(t, dir, f)
	if res.Verdict != proof.VerdictConfirmed {
		t.Fatalf("verdict %s: %s", res.Verdict, res.Evidence)
	}
	tst, err := generator.New().Generate(context.Background(), dir, f, res)
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "lock.sh")
	put(t, script, string(tst.Content))
	return func() bool {
		cmd := exec.Command("sh", script)
		cmd.Dir = dir
		return cmd.Run() != nil
	}
}

func TestMovedSecretIsNotRefuted(t *testing.T) {
	line := "token = \"" + fakeToken + "\"\n"
	for _, c := range []struct {
		name, rule, content string
		start               int
		want                proof.Verdict
	}{
		{"moved", "github-pat", "x = 1\n" + line + "y = 2\n", 3, proof.VerdictInconclusive},
		{"past end", "github-pat", line, 4, proof.VerdictInconclusive},
		{"past end, no rule shape", "generic-api-key", line, 4, proof.VerdictInconclusive},
		{"removed", "github-pat", "x = 1\ny = 2\nz = 3\n", 3, proof.VerdictRefuted},
		{"removed, file shrank", "github-pat", "x = 1\n", 4, proof.VerdictRefuted},
	} {
		dir := t.TempDir()
		put(t, filepath.Join(dir, "config.py"), c.content)
		res := judge(t, dir, finding.Finding{Tool: "gitleaks", RuleID: c.rule,
			Location: finding.Location{Path: "config.py", StartLine: c.start}})
		if res.Verdict != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, res.Verdict, res.Evidence, c.want)
		}
	}
}

func evalFinding() finding.Finding {
	return finding.Finding{Tool: "opengrep", RuleID: "python.eval",
		Location:   finding.Location{Path: "app.py", StartLine: 2, EndLine: 2},
		Properties: map[string]string{"snippet": "eval(user_input)"}}
}

func TestReformattedCodeStaysRed(t *testing.T) {
	for _, before := range []string{"eval(user_input)", "eval( user_input )"} {
		dir := t.TempDir()
		app := filepath.Join(dir, "app.py")
		put(t, app, "def h():\n    "+before+"\n")
		red := lockTest(t, dir, evalFinding())
		for _, after := range []string{"eval( user_input )", "eval (user_input)", "eval(user_input)"} {
			put(t, app, "def h():\n    "+after+"\n")
			if !red() {
				t.Errorf("locked on %q: green on %q", before, after)
			}
		}
		put(t, app, "def h():\n    return None\n")
		if red() {
			t.Errorf("locked on %q: red after the fix", before)
		}
	}
}

func TestSplitConstructIsNotRefuted(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "app.py"), "def h():\n    eval(\n        user_input)\n")
	res := judge(t, dir, evalFinding())
	if res.Verdict != proof.VerdictInconclusive {
		t.Fatalf("%s (%s)", res.Verdict, res.Evidence)
	}
}

// A value with an "s" outside the token charset is what BSD grep misread.
func TestPasswordWithSymbolsStaysRed(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app.py")
	put(t, app, "password = \""+"s3cr!Ts#9vQzsLm2s"+"\"\n")
	red := lockTest(t, dir, finding.Finding{Tool: "gitleaks", RuleID: "generic-api-key",
		Location: finding.Location{Path: "app.py", StartLine: 1}})
	if !red() {
		t.Fatal("green on the vulnerable tree")
	}
	put(t, app, "password = os.environ.get(\"DB_PASSWORD\")\n")
	if red() {
		t.Fatal("red after the fix")
	}
}

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/report"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
)

// actionStep returns the run script of a step in action.yml, so the tests run
// the shipped shell, not a copy of it.
func actionStep(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "- name: "+name {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("step %q not found in action.yml", name)
	}
	var body []string
	inRun := false
	for _, l := range lines[start+1:] {
		if !inRun {
			if strings.TrimSpace(l) == "run: |" {
				inRun = true
			} else if strings.HasPrefix(l, "    - name:") {
				t.Fatalf("step %q has no run block", name)
			}
			continue
		}
		if l != "" && !strings.HasPrefix(l, "        ") {
			break
		}
		body = append(body, strings.TrimPrefix(l, "        "))
	}
	if !inRun {
		t.Fatalf("step %q has no run block", name)
	}
	return strings.Join(body, "\n")
}

// runStep writes the script and runs it with bash the way the runner does.
func runStep(t *testing.T, script, dir string, env []string) ([]byte, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "step.sh")
	if err := os.WriteFile(file, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "--noprofile", "--norc", "-eo", "pipefail", file)
	cmd.Dir = dir
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// readTree maps every file under root (relative, slash-separated) to its body.
// Symlinks are reported with a "symlink:" prefix.
func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		switch {
		case rel == ".":
		case fi.Mode()&os.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			out[rel] = "symlink:" + target
		case fi.IsDir():
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out[rel] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// pullRequestRepo builds a base commit and a pull request commit in a shallow
// clone, so the base commit must be fetched. The project lives in sub/app to
// exercise a path input.
func pullRequestRepo(t *testing.T, base, head map[string]string) (clone, baseSHA string) {
	t.Helper()
	origin := t.TempDir()
	gitIn(t, origin, "init", "-q", "-b", "main")
	writeTree(t, origin, base)
	gitIn(t, origin, "add", "-A")
	gitIn(t, origin, "commit", "-q", "-m", "base")
	baseSHA = gitIn(t, origin, "rev-parse", "HEAD")
	gitIn(t, origin, "checkout", "-q", "-b", "pr")
	// Replace the whole base tree with the head tree.
	gitIn(t, origin, "rm", "-q", "-r", "--", ".")
	writeTree(t, origin, head)
	gitIn(t, origin, "add", "-A")
	gitIn(t, origin, "commit", "-q", "-m", "pr", "--allow-empty")

	clone = t.TempDir()
	cmd := exec.Command("git", "clone", "-q", "--depth=1", "--branch", "pr", "file://"+origin, clone)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	return clone, baseSHA
}

const (
	baseTestSh   = "exit 1\n"
	baseStatus   = `[{"findingId":"f1","path":".redgreen/tests/a.sh","state":"red"}]` + "\n"
	baseBaseline = `{"accepted":[]}` + "\n"
)

func baseProject(extra map[string]string) map[string]string {
	m := map[string]string{
		"sub/app/.redgreen/tests/a.sh":        baseTestSh,
		"sub/app/.redgreen/tests/status.json": baseStatus,
		"sub/app/.redgreen-baseline.json":     baseBaseline,
		"sub/app/main.go":                     "package main\n",
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// baseStepEnv is what the runner gives the step, minus the token it fetches with.
func baseStepEnv(path, sha string) []string {
	return append(os.Environ(),
		"INPUT_PATH="+path,
		"INPUT_TRUST_HEAD_BASELINE=false",
		"BASE_SHA="+sha,
		"FETCH_TOKEN=test-token",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
	)
}

func TestActionSarifCategory(t *testing.T) {
	data, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	inputs, steps, ok := strings.Cut(string(data), "\noutputs:")
	if !ok {
		t.Fatal("missing action outputs")
	}
	_, category, ok := strings.Cut(inputs, "\n  category:\n")
	category, _, _ = strings.Cut(category, "\n\n")
	if !ok || !strings.Contains(category, "default: redgreen") {
		t.Error("category should default to redgreen")
	}
	if !strings.Contains(steps, "category: ${{ inputs.category }}") {
		t.Error("the upload must use the configured category")
	}
}

func TestActionPullRequestUsesBaseSavedTests(t *testing.T) {
	const sub = "sub/app"
	withoutBaseline := baseProject(nil)
	delete(withoutBaseline, sub+"/.redgreen-baseline.json")
	cases := map[string]struct {
		head map[string]string
		want map[string]string // expected .redgreen and baseline under sub/app
	}{
		"edited script to exit 0": {
			head: baseProject(map[string]string{
				sub + "/.redgreen/tests/a.sh": "exit 0\n",
			}),
		},
		"deleted script and status entry": {
			head: baseProject(map[string]string{
				sub + "/.redgreen/tests/status.json": "[]\n",
			}),
		},
		"added script without status entry": {
			head: baseProject(map[string]string{
				sub + "/.redgreen/tests/b.sh": "touch marker\n",
			}),
		},
		"deleted baseline": {head: withoutBaseline},
		"edited baseline": {
			head: baseProject(map[string]string{
				sub + "/.redgreen-baseline.json": `{"accepted":[{"id":"f1"}]}` + "\n",
			}),
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			clone, sha := pullRequestRepo(t, baseProject(nil), tc.head)
			out, err := runStep(t, actionStep(t, "Use the base branch's baseline and saved tests"), clone, baseStepEnv(sub, sha))
			if err != nil {
				t.Fatalf("step failed: %v\n%s", err, out)
			}
			got := readTree(t, filepath.Join(clone, sub, ".redgreen"))
			want := map[string]string{
				"tests/a.sh":        baseTestSh,
				"tests/status.json": baseStatus,
			}
			if len(got) != len(want) {
				t.Fatalf("saved tests = %v, want exactly the base branch's", got)
			}
			for k, v := range want {
				if got[k] != v {
					t.Fatalf("%s = %q, want the base branch's %q", k, got[k], v)
				}
			}
			if b := readTree(t, filepath.Join(clone, sub)); b[".redgreen-baseline.json"] != baseBaseline {
				t.Fatalf("baseline = %q, want the base branch's", b[".redgreen-baseline.json"])
			}
			if _, err := os.Stat(filepath.Join(clone, sub, "marker")); err == nil {
				t.Fatal("a pull request script ran during the step")
			}
		})
	}
}

func TestActionPullRequestWithoutBaseTestsRemovesHeadTests(t *testing.T) {
	base := map[string]string{"sub/app/main.go": "package main\n"}
	head := map[string]string{
		"sub/app/main.go":                     "package main\n",
		"sub/app/.redgreen/tests/a.sh":        "exit 0\n",
		"sub/app/.redgreen/tests/evil.sh":     "touch marker\n",
		"sub/app/.redgreen/tests/status.json": `[]` + "\n",
	}
	clone, sha := pullRequestRepo(t, base, head)
	// A symlink the pull request adds to its tests directory must go too.
	if err := os.Symlink("/etc/passwd", filepath.Join(clone, "sub/app/.redgreen/tests/link.sh")); err != nil {
		t.Fatal(err)
	}
	out, err := runStep(t, actionStep(t, "Use the base branch's baseline and saved tests"), clone, baseStepEnv("sub/app", sha))
	if err != nil {
		t.Fatalf("step failed: %v\n%s", err, out)
	}
	if got := readTree(t, filepath.Join(clone, "sub/app/.redgreen/tests")); len(got) != 0 {
		t.Fatalf("pull request tests survived: %v", got)
	}
}

func TestActionDropsSymlinksFromBaseTests(t *testing.T) {
	origin := t.TempDir()
	gitIn(t, origin, "init", "-q", "-b", "main")
	writeTree(t, origin, baseProject(nil))
	if err := os.Symlink("/etc/passwd", filepath.Join(origin, "sub/app/.redgreen/tests/link.sh")); err != nil {
		t.Fatal(err)
	}
	gitIn(t, origin, "add", "-A")
	gitIn(t, origin, "commit", "-q", "-m", "base")
	sha := gitIn(t, origin, "rev-parse", "HEAD")
	clone := t.TempDir()
	gitIn(t, clone, "init", "-q", "-b", "pr")
	gitIn(t, clone, "remote", "add", "origin", "file://"+origin)
	gitIn(t, clone, "fetch", "-q", "--depth=1", "origin", sha)
	gitIn(t, clone, "checkout", "-q", sha)
	out, err := runStep(t, actionStep(t, "Use the base branch's baseline and saved tests"), clone, baseStepEnv("sub/app", sha))
	if err != nil {
		t.Fatalf("step failed: %v\n%s", err, out)
	}
	got := readTree(t, filepath.Join(clone, "sub/app/.redgreen/tests"))
	if _, ok := got["link.sh"]; ok {
		t.Fatalf("symlink from the base branch was kept: %v", got)
	}
	if got["a.sh"] != baseTestSh {
		t.Fatalf("a.sh = %q", got["a.sh"])
	}
}

func TestActionRefusesSymlinkedStateDir(t *testing.T) {
	base := baseProject(nil)
	head := baseProject(nil)
	clone, sha := pullRequestRepo(t, base, head)
	state := filepath.Join(clone, "sub/app/.redgreen")
	if err := os.RemoveAll(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), state); err != nil {
		t.Fatal(err)
	}
	out, err := runStep(t, actionStep(t, "Use the base branch's baseline and saved tests"), clone, baseStepEnv("sub/app", sha))
	if err == nil {
		t.Fatalf("symlinked .redgreen accepted:\n%s", out)
	}
	if !strings.Contains(string(out), "symbolic link") {
		t.Fatalf("no clear message:\n%s", out)
	}
}

func TestActionFetchDoesNotPersistToken(t *testing.T) {
	clone, sha := pullRequestRepo(t, baseProject(nil), baseProject(nil))
	out, err := runStep(t, actionStep(t, "Use the base branch's baseline and saved tests"), clone, baseStepEnv("sub/app", sha))
	if err != nil {
		t.Fatalf("step failed: %v\n%s", err, out)
	}
	if cfg := gitIn(t, clone, "config", "--local", "--list"); strings.Contains(cfg, "extraheader") || strings.Contains(cfg, "test-token") {
		t.Fatalf("fetch credentials were stored in .git/config:\n%s", cfg)
	}
}

// The run step gives redgreen a fixed set of variables only. The fake binary
// records its environment and arguments.
func TestActionRunStepScrubsEnvironment(t *testing.T) {
	for _, tc := range []struct {
		verify   string
		wantArgs string
	}{
		{"true", "check\n.\n"},
		{"false", "check\n--no-verify\n.\n"},
	} {
		// No "=" in the subtest name: t.TempDir embeds it, and env would read the path as an assignment.
		t.Run("verify-"+tc.verify, func(t *testing.T) {
			dir := t.TempDir()
			runnerTemp := t.TempDir()
			envFile := filepath.Join(dir, "env.txt")
			argsFile := filepath.Join(dir, "args.txt")
			fake := "#!/bin/sh\n/usr/bin/env > '" + envFile + "'\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\nexit 1\n"
			if err := os.WriteFile(filepath.Join(runnerTemp, "redgreen"), []byte(fake), 0o755); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(dir, "output.txt")
			env := []string{
				"PATH=" + os.Getenv("PATH"),
				"HOME=/home/runner",
				"DOCKER_HOST=tcp://docker:2376",
				"DOCKER_TLS_VERIFY=1",
				"DOCKER_CERT_PATH=/certs/client",
				"ACTIONS_RUNTIME_TOKEN=runtime-secret",
				"GITHUB_TOKEN=token-secret",
				"INPUT_PATH=.",
				"INPUT_VERIFY=" + tc.verify,
				"RUNNER_TEMP=" + runnerTemp,
				"GITHUB_OUTPUT=" + output,
			}
			out, err := runStep(t, actionStep(t, "Run redgreen check"), dir, env)
			if err != nil {
				t.Fatalf("step failed: %v\n%s", err, out)
			}
			envData, err := os.ReadFile(envFile)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"ACTIONS_RUNTIME_TOKEN", "GITHUB_TOKEN", "runtime-secret", "token-secret"} {
				if strings.Contains(string(envData), secret) {
					t.Fatalf("redgreen received %s:\n%s", secret, envData)
				}
			}
			if !strings.Contains(string(envData), "HOME=/home/runner") || !strings.Contains(string(envData), "PATH=") {
				t.Fatalf("PATH or HOME missing:\n%s", envData)
			}
			for _, docker := range []string{"DOCKER_HOST=tcp://docker:2376", "DOCKER_TLS_VERIFY=1", "DOCKER_CERT_PATH=/certs/client"} {
				if !strings.Contains(string(envData), docker) {
					t.Fatalf("%s missing:\n%s", docker, envData)
				}
			}
			if args, _ := os.ReadFile(argsFile); string(args) != tc.wantArgs {
				t.Fatalf("args = %q, want %q", args, tc.wantArgs)
			}
			if o, _ := os.ReadFile(output); string(o) != "exit-code=1\n" {
				t.Fatalf("step outputs = %q", o)
			}
		})
	}
}

// pathWithout returns a PATH with links to every command on the current one
// except the named one, as on a runner that does not have it.
func pathWithout(t *testing.T, name string) string {
	t.Helper()
	bin := t.TempDir()
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.Name() == name {
				continue
			}
			// The first command of a name wins, as in a lookup on PATH.
			if err := os.Symlink(filepath.Join(dir, entry.Name()), filepath.Join(bin, entry.Name())); err != nil && !os.IsExist(err) {
				t.Fatal(err)
			}
		}
	}
	return bin
}

// Code scanning reads the uploaded paths from the repository root, so a scan of
// a subfolder needs the folder in front of them.
func TestActionRunStepSARIFPathsStartAtRepositoryRoot(t *testing.T) {
	report, err := report.SARIF([]finding.Finding{
		{ID: "f1", RuleID: "r1", Location: finding.Location{Path: "cmd/main.go", StartLine: 3}},
		{ID: "f2", RuleID: "r2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		git, jq    bool
		want       string
	}{
		{"root", ".", true, true, "cmd/main.go"},
		{"subfolder", "services/api", true, true, "services/api/cmd/main.go"},
		{"subfolder-dot-slash", "./services/api/", true, true, "services/api/cmd/main.go"},
		{"no-git", "services/api", false, true, "cmd/main.go"},
		{"no-jq", "services/api", true, false, "cmd/main.go"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := exec.LookPath("jq"); tc.jq && err != nil {
				t.Skip("jq is not installed")
			}
			dir, runnerTemp := t.TempDir(), t.TempDir()
			if tc.git {
				if out, err := exec.Command("git", "init", "-q", dir).CombinedOutput(); err != nil {
					t.Fatalf("git init: %v\n%s", err, out)
				}
			}
			state := filepath.Join(dir, tc.path, ".redgreen")
			if err := os.MkdirAll(state, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, "report.sarif"), report, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(runnerTemp, "redgreen"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			path := os.Getenv("PATH")
			if !tc.jq {
				path = pathWithout(t, "jq")
			}
			output := filepath.Join(runnerTemp, "output.txt")
			out, err := runStep(t, actionStep(t, "Run redgreen check"), dir, []string{
				"PATH=" + path,
				"INPUT_PATH=" + tc.path,
				"INPUT_VERIFY=true",
				"RUNNER_TEMP=" + runnerTemp,
				"GITHUB_OUTPUT=" + output,
			})
			if err != nil {
				t.Fatalf("step failed: %v\n%s", err, out)
			}
			if warned := bytes.Contains(out, []byte("::warning::")); warned == tc.jq {
				t.Fatalf("warned = %v, want %v\n%s", warned, !tc.jq, out)
			}

			outputs, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			_, file, ok := strings.Cut(strings.TrimSpace(string(outputs)), "sarif-file=")
			if !ok {
				t.Fatalf("no sarif-file in step outputs %q", outputs)
			}
			if !filepath.IsAbs(file) {
				file = filepath.Join(dir, file)
			}
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			uploaded, err := sarif.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			if len(uploaded) != 2 || uploaded[0].Location.Path != tc.want || uploaded[1].Location.Path != "" {
				t.Fatalf("uploaded findings = %+v, want path %q and an empty path", uploaded, tc.want)
			}
			if kept, _ := os.ReadFile(filepath.Join(state, "report.sarif")); !bytes.Equal(kept, report) {
				t.Fatal("the report in the checked directory changed")
			}
		})
	}
}

func TestActionOnlyReportsAnExitCodeWhenCheckRan(t *testing.T) {
	step := actionStep(t, "Fail with redgreen's exit code")
	for code, want := range map[string]int{"": 0, "0": 0, "1": 1, "2": 2} {
		out, err := runStep(t, step, t.TempDir(), []string{"CHECK_EXIT=" + code})
		if want == 0 {
			if err != nil || len(out) != 0 {
				t.Errorf("CHECK_EXIT=%q: expected silent success, got %v, %s", code, err, out)
			}
			continue
		}
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != want || !strings.Contains(string(out), "redgreen check exited with "+code) {
			t.Errorf("CHECK_EXIT=%q: got %v, %s", code, err, out)
		}
	}
}

package stage1

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// fakeDocker answers ImageDigest from a map and, on Run, drops the
// scripted SARIF into the /out mount so the runner reads it like real
// scanner output.
type fakeDocker struct {
	digests map[string]string // image -> digest; missing means pull fails
	reports map[string]string // image -> SARIF written into /out
	runErr  map[string]error  // image -> Run error
	runs    []RunOptions
}

func (f *fakeDocker) ImageDigest(_ context.Context, image string) (string, error) {
	if d, ok := f.digests[image]; ok {
		return d, nil
	}
	return "", errors.New("cannot pull " + image)
}

func (f *fakeDocker) Run(_ context.Context, opts RunOptions) error {
	f.runs = append(f.runs, opts)
	if err := f.runErr[opts.Image]; err != nil && f.reports[opts.Image] == "" {
		return err
	}
	if rep := f.reports[opts.Image]; rep != "" {
		for _, m := range opts.Mounts {
			if m.Target == "/out" {
				if err := os.WriteFile(filepath.Join(m.Source, "report.sarif"), []byte(rep), 0o644); err != nil {
					return err
				}
			}
		}
	}
	return f.runErr[opts.Image]
}

func (f *fakeDocker) runsFor(image string) int {
	n := 0
	for _, r := range f.runs {
		if r.Image == image {
			n++
		}
	}
	return n
}

const toolAReport = `{
  "version": "2.1.0",
  "runs": [{"tool": {"driver": {"name": "toola"}},
    "results": [
      {"ruleId": "SECRET-1", "level": "error",
       "message": {"text": "hardcoded token"},
       "locations": [{"physicalLocation": {
         "artifactLocation": {"uri": "src/keys.txt"},
         "region": {"startLine": 9}}}]}
    ]}]
}`

// toolB reports the same issue at the same location with different
// severity, plus a second unique issue.
const toolBReport = `{
  "version": "2.1.0",
  "runs": [{"tool": {"driver": {"name": "toolb"}},
    "results": [
      {"ruleId": "SECRET-1", "level": "warning",
       "message": {"text": "hardcoded token"},
       "locations": [{"physicalLocation": {
         "artifactLocation": {"uri": "/src/src/keys.txt"},
         "region": {"startLine": 9}}}]},
      {"ruleId": "CVE-9", "level": "note",
       "message": {"text": "old dep"},
       "locations": [{"physicalLocation": {
         "artifactLocation": {"uri": "go.sum"},
         "region": {"startLine": 1}}}]}
    ]}]
}`

func newTestRunner(t *testing.T, f *fakeDocker, toolSpecs []toolSpec) (*Runner, string) {
	t.Helper()
	dir := t.TempDir()
	r := NewRunner(f, NewCache(dir))
	r.tools = toolSpecs
	r.commitHash = func(string) string { return "deadbeef" }
	return r, dir
}

func TestRunnerMergesAndSkips(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a", "img/b:v2": "sha256:b"},
		reports: map[string]string{"img/a:v1": toolAReport, "img/b:v2": toolBReport},
	}
	specs := []toolSpec{
		{name: "toola", image: "img/a:v1"},
		{name: "toolb", image: "img/b:v2"},
		{name: "gone", image: "img/missing:v1"}, // no digest -> skipped
		{name: "empty", image: "img/empty:v1"},  // resolves but reports nothing
	}
	fake.digests["img/empty:v1"] = "sha256:e"

	r, _ := newTestRunner(t, fake, specs)
	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// toolb's medium SECRET-1 merges into toola's high SECRET-1;
	// CVE-9 survives on its own.
	if len(res.Findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(res.Findings), res.Findings)
	}
	var merged, other finding.Finding
	for _, f := range res.Findings {
		if f.RuleID == "SECRET-1" {
			merged = f
		} else {
			other = f
		}
	}
	if merged.Severity != finding.SeverityHigh {
		t.Errorf("merged severity = %s, want high", merged.Severity)
	}
	if merged.ID == "" {
		t.Error("merged finding has no fingerprint")
	}
	if tools := merged.Properties["tools"]; tools != "toola,toolb" {
		t.Errorf("merged tools = %q, want toola,toolb", tools)
	}
	if other.Tool != "toolb" {
		t.Errorf("unique finding tool = %s, want toolb", other.Tool)
	}

	if len(res.Ran) != 2 || res.Ran[0] != "toola" || res.Ran[1] != "toolb" {
		t.Errorf("Ran = %v", res.Ran)
	}
	if len(res.Skipped) != 2 {
		t.Fatalf("Skipped = %v, want 2 entries", res.Skipped)
	}
	if res.Skipped[0].Tool != "gone" || res.Skipped[1].Tool != "empty" {
		t.Errorf("Skipped = %v", res.Skipped)
	}
}

func TestRunnerCachesPerTool(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a"},
		reports: map[string]string{"img/a:v1": toolAReport},
	}
	specs := []toolSpec{{name: "toola", image: "img/a:v1"}}
	dir := t.TempDir()
	r, _ := newTestRunner(t, fake, specs)

	if _, err := r.Run(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	if n := fake.runsFor("img/a:v1"); n != 1 {
		t.Fatalf("container ran %d times, want 1 (second run should hit cache)", n)
	}
}

func TestRunnerRespectsCacheInvalidation(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a"},
		reports: map[string]string{"img/a:v1": toolAReport},
	}
	specs := []toolSpec{{name: "toola", image: "img/a:v1"}}
	dir := t.TempDir()
	r, _ := newTestRunner(t, fake, specs)

	r.Run(context.Background(), dir)
	// new image digest -> cache miss
	fake.digests["img/a:v1"] = "sha256:a2"
	r.Run(context.Background(), dir)
	if n := fake.runsFor("img/a:v1"); n != 2 {
		t.Fatalf("container ran %d times, want 2 after digest change", n)
	}
}

func TestRunnerKeepsFindingsOnNonZeroExit(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a"},
		reports: map[string]string{"img/a:v1": toolAReport},
		runErr:  map[string]error{"img/a:v1": errors.New("exit status 1")},
	}
	specs := []toolSpec{{name: "toola", image: "img/a:v1"}}
	r, _ := newTestRunner(t, fake, specs)

	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("got %d findings, want 1 despite non-zero exit", len(res.Findings))
	}
	if len(res.Skipped) != 0 {
		t.Fatalf("tool wrongly skipped: %v", res.Skipped)
	}
}

const cleanReport = `{
  "version": "2.1.0",
  "runs": [{"tool": {"driver": {"name": "toolc"}}, "results": []}]
}`

func TestRunnerCleanScanIsNotSkipped(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/c:v1": "sha256:c"},
		reports: map[string]string{"img/c:v1": cleanReport},
	}
	r, _ := newTestRunner(t, fake, []toolSpec{{name: "toolc", image: "img/c:v1"}})
	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Ran) != 1 || res.Ran[0] != "toolc" {
		t.Errorf("Ran = %v, want [toolc]", res.Ran)
	}
	if len(res.Skipped) != 0 {
		t.Errorf("Skipped = %v, want none", res.Skipped)
	}
}

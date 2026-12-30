package stage1

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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
	mu      sync.Mutex // Run is called from parallel scanners
}

func (f *fakeDocker) ImageDigest(_ context.Context, image string) (string, error) {
	if d, ok := f.digests[image]; ok {
		return d, nil
	}
	return "", errors.New("cannot pull " + image)
}

func (f *fakeDocker) Run(_ context.Context, opts RunOptions) error {
	f.mu.Lock()
	f.runs = append(f.runs, opts)
	f.mu.Unlock()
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

func TestCollectSARIFSizeLimit(t *testing.T) {
	dir := t.TempDir()
	valid := []byte(`{"version":"2.1.0","runs":[]}`)
	const limit = 128
	exact := append(append([]byte(nil), valid...), bytes.Repeat([]byte(" "), limit-len(valid))...)
	if err := os.WriteFile(filepath.Join(dir, "exact.sarif"), exact, 0o600); err != nil {
		t.Fatal(err)
	}
	_, parsed, err := collectSARIF(dir, limit)
	if err != nil || parsed != 1 {
		t.Fatalf("exact limit: parsed=%d err=%v", parsed, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "exact.sarif"), append(exact, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	_, parsed, err = collectSARIF(dir, limit)
	if err == nil || parsed != 0 || !strings.Contains(err.Error(), "128 bytes") {
		t.Fatalf("over limit: parsed=%d err=%v", parsed, err)
	}
}

func TestRunnerSkipsOversizedReport(t *testing.T) {
	fake := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a"},
		reports: map[string]string{"img/a:v1": toolAReport},
	}
	r, _ := newTestRunner(t, fake, []toolSpec{{name: "toola", image: "img/a:v1"}})
	r.reportLimit = 32
	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Ran) != 0 || len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0].Reason, "32 bytes") {
		t.Fatalf("result = %+v", res)
	}
}

func mountFor(runs []RunOptions, image, target string) (Mount, bool) {
	for _, run := range runs {
		if run.Image != image {
			continue
		}
		for _, m := range run.Mounts {
			if m.Target == target {
				return m, true
			}
		}
	}
	return Mount{}, false
}

func TestRunnerTrivyUsesSharedCacheDir(t *testing.T) {
	cacheHome := t.TempDir()
	t.Setenv("REDGREEN_CACHE_DIR", cacheHome)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(t.TempDir(), "xdg"))

	fake := &fakeDocker{
		digests: map[string]string{"img/trivy:v1": "sha256:t"},
		reports: map[string]string{"img/trivy:v1": cleanReport},
	}
	r, projectDir := newTestRunner(t, fake, []toolSpec{{name: "trivy", image: "img/trivy:v1"}})

	if _, err := r.Run(context.Background(), t.TempDir()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	m, ok := mountFor(fake.runs, "img/trivy:v1", "/cache")
	if !ok {
		t.Fatal("trivy run missing /cache mount")
	}
	want := filepath.Join(cacheHome, "trivy-db")
	if m.Source != want {
		t.Fatalf("cache source = %q, want %q", m.Source, want)
	}
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("shared cache dir not created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(projectDir, ".redgreen", "cache", "trivy-db")); !os.IsNotExist(err) {
		t.Fatalf("project trivy cache should not exist, stat err=%v", err)
	}
}

func TestRunnerTrivyCacheDefaultsToUserCacheDir(t *testing.T) {
	cacheHome := t.TempDir()
	t.Setenv("HOME", cacheHome)
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("REDGREEN_CACHE_DIR", "")

	fake := &fakeDocker{
		digests: map[string]string{"img/trivy:v1": "sha256:t"},
		reports: map[string]string{"img/trivy:v1": cleanReport},
	}
	r, _ := newTestRunner(t, fake, []toolSpec{{name: "trivy", image: "img/trivy:v1"}})

	if _, err := r.Run(context.Background(), t.TempDir()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	m, ok := mountFor(fake.runs, "img/trivy:v1", "/cache")
	if !ok {
		t.Fatal("trivy run missing /cache mount")
	}
	base, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(base, "redgreen", "trivy-db")
	if m.Source != want {
		t.Fatalf("cache source = %q, want %q", m.Source, want)
	}
}

// Without a user cache trivy is skipped rather than given a cache inside the
// scanned project, where the scanners would read it.
func TestRunnerTrivyNeedsUserCache(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "")

	fake := &fakeDocker{
		digests: map[string]string{"img/trivy:v1": "sha256:t"},
		reports: map[string]string{"img/trivy:v1": cleanReport},
	}
	r, projectDir := newTestRunner(t, fake, []toolSpec{{name: "trivy", image: "img/trivy:v1"}})

	res, err := r.Run(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if fake.runsFor("img/trivy:v1") != 0 {
		t.Fatal("trivy ran without a user cache")
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Tool != "trivy" {
		t.Fatalf("Skipped = %v, want trivy", res.Skipped)
	}
	if _, err := os.Stat(filepath.Join(projectDir, ".redgreen", "cache", "trivy-db")); err == nil {
		t.Fatal("trivy database directory created inside the project")
	}
}

func TestRunnerAdvisoryCacheExpires(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())

	var specs []toolSpec
	fake := &fakeDocker{digests: map[string]string{}, reports: map[string]string{}}
	for _, s := range tools {
		if s.name != "trivy" && s.name != "osv-scanner" && s.name != "gitleaks" {
			continue
		}
		specs = append(specs, s)
		fake.digests[s.image] = "sha256:" + s.name
		if s.name == "gitleaks" {
			fake.reports[s.image] = toolAReport
		} else {
			fake.reports[s.image] = cleanReport
		}
	}
	dir := t.TempDir()
	r, cacheDir := newTestRunner(t, fake, specs)

	for i := 0; i < 2; i++ {
		if _, err := r.Run(context.Background(), dir); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range specs {
		if n := fake.runsFor(s.image); n != 1 {
			t.Fatalf("%s ran %d times before expiry, want 1", s.name, n)
		}
	}

	entries, err := os.ReadDir(filepath.Join(cacheDir, ".redgreen", "cache"))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-25 * time.Hour)
	for _, entry := range entries {
		p := filepath.Join(cacheDir, ".redgreen", "cache", entry.Name())
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := r.Run(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	for _, s := range specs {
		want := 1
		if s.cacheMaxAge > 0 {
			want = 2
		}
		if n := fake.runsFor(s.image); n != want {
			t.Errorf("%s ran %d times after 25h, want %d", s.name, n, want)
		}
	}
}

func TestRunnerNonTrivyHasNoCacheMount(t *testing.T) {
	t.Setenv("REDGREEN_CACHE_DIR", t.TempDir())

	fake := &fakeDocker{
		digests: map[string]string{"img/a:v1": "sha256:a"},
		reports: map[string]string{"img/a:v1": toolAReport},
	}
	r, _ := newTestRunner(t, fake, []toolSpec{{name: "toola", image: "img/a:v1"}})

	if _, err := r.Run(context.Background(), t.TempDir()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if _, ok := mountFor(fake.runs, "img/a:v1", "/cache"); ok {
		t.Fatal("non-trivy tool should not get /cache mount")
	}
}

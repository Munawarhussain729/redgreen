// Package stage1 runs the free scanners (gitleaks, osv-scanner, trivy,
// checkov, opengrep) in locked-down Docker containers and merges their
// SARIF output into one deduplicated finding list. A scanner that is
// missing or fails is recorded as skipped and never aborts the run.
package stage1

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/progress"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
	"github.com/Munawarhussain729/redgreen/internal/usercache"
)

// Skip records a tool that produced no findings, and why.
type Skip struct {
	Tool   string
	Reason string
}

// Result is the merged outcome of one run.
type Result struct {
	Findings []finding.Finding // deduplicated, fingerprinted, sorted
	Skipped  []Skip
	Ran      []string // tools that produced a report (cached counts)
	// NotApplicable lists tools left out because the tree has nothing they
	// check. That is not a skip: the scan is still complete without them.
	NotApplicable []string
}

type Runner struct {
	docker DockerClient
	cache  *Cache
	tools  []toolSpec
	// toolTimeout bounds image lookup/pull, rule preparation and each scan.
	toolTimeout time.Duration
	// toolTimeouts overrides toolTimeout for the named tools. Tests use it
	// to bound only the scanner meant to hang.
	toolTimeouts map[string]time.Duration
	// commitHash resolves the scan target's HEAD; overridable in tests.
	commitHash func(dir string) string
	// fetchRegistry and now let tests stand in for the network and the clock
	// behind the pinned opengrep ruleset, see registry.go.
	fetchRegistry registryFetch
	now           func() time.Time
	reportLimit   int64
}

func NewRunner(d DockerClient, c *Cache) *Runner {
	return &Runner{
		docker:        d,
		cache:         c,
		tools:         tools,
		toolTimeout:   DefaultToolTimeout,
		commitHash:    gitHead,
		fetchRegistry: fetchRegistryRules,
		now:           time.Now,
		reportLimit:   maxSARIFReportSize,
	}
}

// SetToolTimeout changes the per-scanner limit, including image pulls and setup.
func (r *Runner) SetToolTimeout(timeout time.Duration) {
	r.toolTimeout = timeout
}

// Run scans dir with every tool and returns the merged result.
// The source is mounted read-only at /src; each tool gets a private
// writable scratch dir at /out. Nothing else is mounted — no docker
// socket, no ~/.ssh, no cloud credentials, no env passthrough.
func (r *Runner) Run(ctx context.Context, dir string) (*Result, error) {
	src, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(src); err != nil {
		return nil, fmt.Errorf("scan dir: %w", err)
	}
	// the key covers uncommitted and ignored files too
	commit := r.commitHash(src) + "\x00" + treeState(src)

	res := &Result{}
	active := make([]bool, len(r.tools))
	for i, t := range r.tools {
		active[i] = t.appliesTo == nil || t.appliesTo(src)
		if !active[i] {
			res.NotApplicable = append(res.NotApplicable, t.name)
		}
	}

	// Scanners are independent containers, so they run side by side. Results
	// are merged in tool order below so the output does not depend on timing.
	outs := make([]toolOutcome, len(r.tools))
	sem := make(chan struct{}, maxParallelTools)
	var wg sync.WaitGroup
	for i, t := range r.tools {
		if !active[i] {
			continue
		}
		wg.Add(1)
		go func(i int, t toolSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			done := progress.Start(ctx, fmt.Sprintf("scan: [%d/%d] %s", i+1, len(r.tools), t.name))
			fs, err := r.runTool(ctx, t, src, commit)
			if err != nil {
				done("skipped")
			} else {
				done("done")
			}
			outs[i] = toolOutcome{findings: fs, err: err}
		}(i, t)
	}
	wg.Wait()

	for i, t := range r.tools {
		if !active[i] {
			continue
		}
		if outs[i].err != nil {
			res.Skipped = append(res.Skipped, Skip{Tool: t.name, Reason: outs[i].err.Error()})
			continue
		}
		res.Ran = append(res.Ran, t.name)
		res.Findings = append(res.Findings, outs[i].findings...)
	}
	// later stages read these paths on the host, so drop the container
	// mount prefix before anything is stored
	for i := range res.Findings {
		res.Findings[i].Location.Path = normalizePath(res.Findings[i].Location.Path)
	}
	res.Findings = dropStateFindings(src, res.Findings)
	res.Findings = dropExampleKeyFindings(src, res.Findings)
	res.Findings = Dedup(res.Findings)
	return res, nil
}

// maxParallelTools caps how many scanner containers run at once. Each one
// may take 2 GB, so the cap keeps the whole run inside a laptop's memory.
const maxParallelTools = 3

// Allow cold image and vulnerability database downloads as well as a scan.
// Each scanner gets the full budget after acquiring its parallelism slot.
const DefaultToolTimeout = 10 * time.Minute

type toolOutcome struct {
	findings []finding.Finding
	err      error
}

// runTool returns the tool's findings; the error is the skip reason.
func (r *Runner) runTool(ctx context.Context, t toolSpec, src, commit string) ([]finding.Finding, error) {
	limit := r.toolTimeout
	if d, ok := r.toolTimeouts[t.name]; ok {
		limit = d
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	fs, err := r.runToolWithContext(ctx, t, src, commit)
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return nil, fmt.Errorf("%s timed out (raise the limit with --scanner-timeout): %w", t.name, ctx.Err())
	case context.Canceled:
		return nil, fmt.Errorf("%s canceled: %w", t.name, ctx.Err())
	}
	return fs, err
}

func (r *Runner) runToolWithContext(ctx context.Context, t toolSpec, src, commit string) ([]finding.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	digest, err := r.docker.ImageDigest(ctx, t.image)
	if err != nil {
		return nil, fmt.Errorf("image unavailable: %w", err)
	}
	// +r3 invalidates entries written before killed scans stopped being
	// recorded as clean and before checkov paths lost their mount prefix.
	version := t.version() + "+r4"
	if t.rules {
		version += "+rules." + rulesVersion()
	}
	var registryRules []byte
	if t.registry {
		path, digest, err := r.pinRegistry(ctx)
		if err != nil {
			return nil, fmt.Errorf("registry rules unavailable: %w", err)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("registry rules unavailable: %w", err)
		}
		// Only rules for languages in the tree are loaded. The filtered
		// ruleset's digest joins the key, so a new language reruns the scan.
		var rulesDigest string
		registryRules, rulesDigest = filterRegistryRules(body, scanLanguages(src))
		version += "+registry." + digest + "+languages." + rulesDigest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if fs, ok := r.cache.LoadFresh(commit, t.name, version, digest, time.Now(), t.cacheMaxAge); ok {
		return fs, nil
	}

	outDir, err := os.MkdirTemp("", "redgreen-"+t.name+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(outDir)
	// MkdirTemp makes it 0700. The container runs as the invoking uid, so
	// the owner bits are enough for it to write /out; nobody else needs in.

	if t.name == "trivy" {
		// The container runs as the invoking user, so the cache mount
		// has to exist and be writable before docker would create it
		// as root.
		db, err := r.trivyDBDir()
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(db, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(db, 0o700); err != nil {
			return nil, err
		}
	}

	rulesDir, err := os.MkdirTemp("", "redgreen-rules-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(rulesDir)
	if err := writeRules(rulesDir); err != nil {
		return nil, err
	}
	scanSrc := src
	if len(t.neutralize) > 0 {
		dir, err := os.MkdirTemp("", "redgreen-clean-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		scanSrc, err = neutralizedTree(src, dir, t.neutralize)
		if err != nil {
			return nil, err
		}
	}
	mounts := r.mounts(t, scanSrc, outDir, rulesDir)
	if t.registry {
		regDir, err := os.MkdirTemp("", "redgreen-registry-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(regDir)
		regFile := filepath.Join(regDir, "registry.yaml")
		if err := os.WriteFile(regFile, registryRules, 0o644); err != nil {
			return nil, err
		}
		mounts = append(mounts, Mount{Source: regFile, Target: registryMount, ReadOnly: true})
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	runErr := r.docker.Run(ctx, RunOptions{
		Image:   t.image,
		Args:    t.args,
		Network: t.network,
		Env:     append([]string{"HOME=/tmp"}, t.env...),
		Mounts:  mounts,
	})

	// A canceled or timed-out scanner may have left a readable but incomplete
	// report. Never treat that as a completed scan or cache it.
	if err := ctx.Err(); err != nil {
		if t.name == "trivy" {
			r.discardTrivyDB()
		}
		return nil, err
	}
	if t.name == "trivy" && runErr != nil && damagedTrivyDB(runErr) {
		r.discardTrivyDB()
	}

	fs, parsed, err := collectSARIF(outDir, r.reportLimit)
	if errors.Is(err, errReportTooLarge) {
		return nil, err
	}
	if len(fs) == 0 {
		if runErr != nil && t.empty != "" && strings.Contains(runErr.Error(), t.empty) {
			return nil, nil
		}
		// A scanner that exited with an error and left no findings may have
		// been killed mid-write; it is a failure, never a clean scan.
		if runErr != nil {
			return nil, runErr
		}
		if parsed == 0 {
			if err != nil {
				return nil, err
			}
			return nil, errors.New("no SARIF output")
		}
		// a report that parsed cleanly with no results and a zero exit is
		// a successful scan
	}
	// A non-zero exit alongside a readable report is how scanners say
	// "found issues" — keep the report.
	for i := range fs {
		fs[i].Tool = t.name
		// checkov names files after the /src mount rather than the project
		if t.name == "checkov" {
			fs[i].Location.Path = strings.TrimPrefix(normalizePath(fs[i].Location.Path), "src/")
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Caching is best-effort; a write failure must not lose the scan.
	_ = r.cache.Store(commit, t.name, version, digest, fs)
	return fs, nil
}

func (r *Runner) mounts(t toolSpec, src, outDir, rulesDir string) []Mount {
	m := []Mount{
		{Source: src, Target: "/src", ReadOnly: true},
		{Source: outDir, Target: "/out"},
	}
	if t.rules {
		m = append(m, Mount{Source: rulesDir, Target: "/rules", ReadOnly: true})
	}
	if t.name == "gitleaks" {
		// gitleaks reads .gitleaksignore from the scanned tree. Mask it with
		// an empty file. Docker can only mount over a path that exists, and
		// the source is read-only, so there is nothing to mask when it is absent.
		// gitleaks does not read a directory, and a file cannot be mounted on one.
		ignore := filepath.Join(src, ".gitleaksignore")
		if _, err := os.Lstat(ignore); err == nil && !isDir(ignore) {
			m = append(m, Mount{Source: filepath.Join(rulesDir, emptyFile), Target: "/src/.gitleaksignore", ReadOnly: true})
		}
	}
	if t.name == "trivy" {
		// persistent vuln DB; survives container removal, so repeat
		// scans skip the multi-hundred-MB download
		db, err := r.trivyDBDir()
		if err == nil {
			m = append(m, Mount{Source: db, Target: "/cache"})
		}
	}
	return m
}

// isDir follows links. A link that does not resolve on the host may still
// resolve inside the container, so it does not count and stays masked.
func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func (r *Runner) trivyDBDir() (string, error) {
	root, err := r.cacheRoot()
	if err != nil {
		return "", fmt.Errorf("cannot resolve trivy cache dir: %w", err)
	}
	return filepath.Join(root, "trivy-db"), nil
}

// damagedTrivyDB reports whether a failed run may have left a bad database:
// the container was killed (137), or Trivy could not load or fetch it. Other
// failures keep the database, which is large to download again.
func damagedTrivyDB(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "exit status 137") || strings.Contains(msg, "DB error")
}

// discardTrivyDB removes the vulnerability database after a Trivy run was
// stopped. Trivy may have been killed mid-download, leaving a partial database
// in the persistent cache. The container is already removed at this point
// (see cliDocker.Run), so nothing is still writing to it. The next run then
// downloads the database again. Other cache contents are kept.
func (r *Runner) discardTrivyDB() {
	db, err := r.trivyDBDir()
	if err != nil {
		return
	}
	_ = os.RemoveAll(filepath.Join(db, "db"))
}

// cacheRoot is redgreen's user cache. It never falls back to the scanned
// project, which the scanners read and an attacker may control.
func (r *Runner) cacheRoot() (string, error) {
	return usercache.Root()
}

// pinRegistry returns the pinned opengrep registry ruleset and its digest.
func (r *Runner) pinRegistry(ctx context.Context) (string, string, error) {
	root, err := r.cacheRoot()
	if err != nil {
		return "", "", err
	}
	return pinRegistryRules(ctx, filepath.Join(root, "opengrep-registry"), r.now(), r.fetchRegistry)
}

const maxSARIFReportSize int64 = 256 << 20

var errReportTooLarge = errors.New("SARIF report exceeds the size limit")

// readReport reads one report, or fails with errReportTooLarge.
func readReport(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w of %d bytes", errReportTooLarge, limit)
	}
	return data, nil
}

// collectSARIF parses every *.sarif file a tool dropped in its out dir
// and reports how many of them parsed. A report over limit fails the whole
// tool: its findings are not known, so the scan is not clean.
func collectSARIF(dir string, limit int64) ([]finding.Finding, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, err
	}
	parsed := 0
	var out []finding.Finding
	var firstErr error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sarif") {
			continue
		}
		data, err := readReport(filepath.Join(dir, e.Name()), limit)
		if errors.Is(err, errReportTooLarge) {
			return nil, 0, err
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		fs, err := sarif.Parse(data)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		parsed++
		out = append(out, fs...)
	}
	if out == nil && parsed == 0 && firstErr != nil {
		return nil, 0, firstErr
	}
	return out, parsed, nil
}

// stateDir is redgreen's own directory in the scanned project. Scanners read
// the whole tree, so without this filter a rescan would report the project's
// reports, caches and generated tests as findings. It also runs on cached
// results, so entries stored before this check are cleaned too.
//
// Secret findings are kept even inside stateDir: a credential committed there
// is still a credential. Earlier versions kept the scan cache under
// stateDir/cache; that directory is always dropped, so nothing in it becomes a
// finding. The scan cache now lives in the user cache. The header line of a
// saved secret test is dropped too (see isTestHeader).
const (
	stateDir = ".redgreen"
	cacheDir = stateDir + "/cache"
)

func dropStateFindings(src string, found []finding.Finding) []finding.Finding {
	out := found[:0]
	for _, f := range found {
		p := path.Clean(normalizePath(f.Location.Path))
		if p == cacheDir || strings.HasPrefix(p, cacheDir+"/") {
			continue
		}
		if (p == stateDir || strings.HasPrefix(p, stateDir+"/")) && (!isSecret(f) || isTestHeader(src, p, f.Location.StartLine)) {
			continue
		}
		out = append(out, f)
	}
	return out
}

var secretTestRe = regexp.MustCompile(`^\.redgreen/tests/([0-9a-f]{32})-secret-regex\.sh$`)

// isTestHeader reports whether the finding is on the "# secret-regex: <ID>"
// line of a saved test. gitleaks reads that ID as an API key. The line must
// hold the ID from the file name and nothing else, so no other value can hide
// there.
func isTestHeader(src, p string, line int) bool {
	m := secretTestRe.FindStringSubmatch(p)
	if m == nil || line != 2 {
		return false
	}
	file := filepath.Join(src, filepath.FromSlash(p))
	if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(file)
	if err != nil {
		return false
	}
	defer f.Close()
	// the first two lines are short; the project decides how big the file is
	data, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return false
	}
	lines := strings.SplitN(string(data), "\n", 3)
	return len(lines) > 1 && strings.TrimSuffix(lines[1], "\r") == "# secret-regex: "+m[1]
}

// TreeKey names the state of a scanned tree: its HEAD commit plus the file
// fingerprint. Scan results and triage verdicts are both keyed on it.
func TreeKey(dir string) string {
	return gitHead(dir) + "\x00" + treeState(dir)
}

func gitHead(dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "nogit"
	}
	return strings.TrimSpace(string(out))
}

// treeState fingerprints the files the scanners can see by path and content.
// Links are recorded by their target text and never followed, and only
// regular files are read, so a fifo or a device cannot block the walk.
// redgreen's own output is left out.
func treeState(dir string) string {
	h := sha256.New()
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			fmt.Fprintf(h, "%s: %v\n", path, err)
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".redgreen" {
				return filepath.SkipDir
			}
			return nil
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				target = err.Error()
			}
			fmt.Fprintf(h, "%s -> %s\n", path, target)
		case d.Type().IsRegular():
			fmt.Fprintf(h, "%s %s\n", path, fileSum(path))
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))
}

// fileSum returns the SHA-256 of a regular file's content, or the error text
// when it cannot be read, so an unreadable file still changes the key.
func fileSum(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "unreadable:" + err.Error()
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "unreadable:" + err.Error()
	}
	return hex.EncodeToString(h.Sum(nil))
}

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
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/progress"
	"github.com/Munawarhussain729/redgreen/internal/sarif"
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
}

type Runner struct {
	docker DockerClient
	cache  *Cache
	tools  []toolSpec
	// commitHash resolves the scan target's HEAD; overridable in tests.
	commitHash func(dir string) string
}

func NewRunner(d DockerClient, c *Cache) *Runner {
	return &Runner{docker: d, cache: c, tools: tools, commitHash: gitHead}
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
	for i, t := range r.tools {
		done := progress.Start(ctx, fmt.Sprintf("scan: [%d/%d] %s", i+1, len(r.tools), t.name))
		fs, err := r.runTool(ctx, t, src, commit)
		if err != nil {
			done("skipped")
			res.Skipped = append(res.Skipped, Skip{Tool: t.name, Reason: err.Error()})
			continue
		}
		done("done")
		res.Ran = append(res.Ran, t.name)
		res.Findings = append(res.Findings, fs...)
	}
	// later stages read these paths on the host, so drop the container
	// mount prefix before anything is stored
	for i := range res.Findings {
		res.Findings[i].Location.Path = normalizePath(res.Findings[i].Location.Path)
	}
	res.Findings = Dedup(res.Findings)
	return res, nil
}

// runTool returns the tool's findings; the error is the skip reason.
func (r *Runner) runTool(ctx context.Context, t toolSpec, src, commit string) ([]finding.Finding, error) {
	digest, err := r.docker.ImageDigest(ctx, t.image)
	if err != nil {
		return nil, fmt.Errorf("image unavailable: %w", err)
	}
	version := t.version()
	if t.rules {
		version += "+rules." + rulesVersion()
	}
	if fs, ok := r.cache.Load(commit, t.name, version, digest); ok {
		return fs, nil
	}

	outDir, err := os.MkdirTemp("", "redgreen-"+t.name+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(outDir)
	// The container runs as the invoking uid, so this is enough for it
	// to write /out.
	if err := os.Chmod(outDir, 0o777); err != nil {
		return nil, err
	}

	if t.name == "trivy" {
		// The container runs as the invoking user, so the cache mount
		// has to exist and be writable before docker would create it
		// as root.
		db, err := r.trivyDBDir()
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(db, 0o777); err != nil {
			return nil, err
		}
		if err := os.Chmod(db, 0o777); err != nil {
			return nil, err
		}
	}

	mounts := r.mounts(t, src, outDir)
	if t.rules {
		rulesDir, err := os.MkdirTemp("", "redgreen-rules-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(rulesDir)
		if err := writeRules(rulesDir); err != nil {
			return nil, err
		}
		mounts = append(mounts, Mount{Source: rulesDir, Target: "/rules", ReadOnly: true})
	}

	runErr := r.docker.Run(ctx, RunOptions{
		Image:   t.image,
		Args:    t.args,
		Network: t.network,
		Env:     append([]string{"HOME=/tmp"}, t.env...),
		Mounts:  mounts,
	})

	fs, parsed, err := collectSARIF(outDir)
	// A report that parsed cleanly with no results is a successful scan.
	if len(fs) == 0 && parsed == 0 {
		if runErr != nil && t.empty != "" && strings.Contains(runErr.Error(), t.empty) {
			return nil, nil
		}
		if runErr != nil {
			return nil, runErr
		}
		if err != nil {
			return nil, err
		}
		return nil, errors.New("no SARIF output")
	}
	// A non-zero exit alongside a readable report is how scanners say
	// "found issues" — keep the report.
	for i := range fs {
		fs[i].Tool = t.name
	}
	// Caching is best-effort; a write failure must not lose the scan.
	_ = r.cache.Store(commit, t.name, version, digest, fs)
	return fs, nil
}

func (r *Runner) mounts(t toolSpec, src, outDir string) []Mount {
	m := []Mount{
		{Source: src, Target: "/src", ReadOnly: true},
		{Source: outDir, Target: "/out"},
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

func (r *Runner) trivyDBDir() (string, error) {
	if dir := os.Getenv("REDGREEN_CACHE_DIR"); dir != "" {
		return filepath.Join(dir, "trivy-db"), nil
	}
	base, err := os.UserCacheDir()
	if err == nil && base != "" {
		return filepath.Join(base, "redgreen", "trivy-db"), nil
	}
	if r.cache != nil && r.cache.dir != "" {
		return filepath.Join(r.cache.dir, "trivy-db"), nil
	}
	return "", fmt.Errorf("cannot resolve trivy cache dir")
}

// collectSARIF parses every *.sarif file a tool dropped in its out dir
// and reports how many of them parsed.
func collectSARIF(dir string) ([]finding.Finding, int, error) {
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
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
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

func gitHead(dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "nogit"
	}
	return strings.TrimSpace(string(out))
}

// treeState fingerprints the files the scanners can see by path, size and
// modification time. redgreen's own output is left out.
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
		if info, err := d.Info(); err == nil {
			fmt.Fprintf(h, "%s %d %d\n", path, info.Size(), info.ModTime().UnixNano())
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))
}

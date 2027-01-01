// Package sandbox replays the unauthorised write behind a suspected
// missing-auth finding inside Docker, and reports whether the write is
// observably accepted. It runs only when asked (redgreen sandbox), never
// as part of scan, prove or lock.
package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Munawarhussain729/redgreen/internal/projectfile"
	"github.com/Munawarhussain729/redgreen/internal/proof"
	"github.com/Munawarhussain729/redgreen/internal/statedir"
)

const (
	installTimeout = 10 * time.Minute
	targetTimeout  = 90 * time.Second
	readyWaitMs    = 20000
	cleanupWait    = 30 * time.Second
)

// ErrUnsupported is returned for projects the sandbox does not handle yet.
var ErrUnsupported = errors.New("sandbox supports only Express apps for now")

// Docker is the seam between this package and the docker CLI, so the
// orchestration can be tested without a daemon.
type Docker interface {
	Output(ctx context.Context, args []string) ([]byte, error)
}

type cliDocker struct{}

// NewDocker returns a Docker backed by the docker CLI. The CLI inherits the
// host environment; the containers it starts do not.
func NewDocker() Docker { return cliDocker{} }

func (cliDocker) Output(ctx context.Context, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = msg[len(msg)-500:]
		}
		return out, fmt.Errorf("docker %s: %w: %s", args[0], err, msg)
	}
	return out, nil
}

// Outcome is the sandbox verdict for one suspected finding.
type Outcome struct {
	FindingID string        `json:"findingId"`
	Path      string        `json:"path"`
	Line      int           `json:"line"`
	Method    string        `json:"method,omitempty"`
	Route     string        `json:"route,omitempty"`
	Verdict   proof.Verdict `json:"verdict"`
	Evidence  string        `json:"evidence"`
}

// Install copies the project into .redgreen/sandbox/app and installs its
// dependencies there with install scripts disabled. This is the only step
// that reaches the network: the install container uses the default bridge
// network so npm can fetch packages. Unless opts allows otherwise, the
// project must fetch only from the public npm registry, and the container
// ignores the project's .npmrc and uses that registry.
func Install(ctx context.Context, dir string, d Docker) error {
	return InstallWithOptions(ctx, dir, d, InstallOptions{})
}

// InstallWithOptions is Install with the checks that opts relaxes.
func InstallWithOptions(ctx context.Context, dir string, d Docker, opts InstallOptions) error {
	if err := statedir.Check(dir); err != nil {
		return err
	}
	pkg, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return fmt.Errorf("read package.json: %w", err)
	}
	if !IsExpress(pkg) {
		return ErrUnsupported
	}
	if !opts.AllowURLDependencies {
		if err := checkSources(dir, pkg); err != nil {
			return err
		}
	}
	base, err := sandboxBase(dir)
	if err != nil {
		return err
	}
	stage := filepath.Join(base, "app")
	if err := os.RemoveAll(stage); err != nil {
		return err
	}
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return err
	}
	if err := CopyTree(dir, stage); err != nil {
		return fmt.Errorf("stage project: %w", err)
	}
	registry := ""
	if !opts.AllowURLDependencies {
		// A project .npmrc can name another registry for a scope, which an
		// environment setting does not override, so it is dropped.
		if err := os.Remove(filepath.Join(stage, ".npmrc")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		registry = publicRegistry
	}

	install := "npm install --ignore-scripts --no-audit --no-fund"
	if _, err := os.Stat(filepath.Join(dir, "package-lock.json")); err == nil {
		install = "npm ci --ignore-scripts --no-audit --no-fund"
	}
	name, err := newName("install")
	if err != nil {
		return err
	}
	ictx, cancel := context.WithTimeout(ctx, installTimeout)
	defer cancel()
	args := installRunArgs(name, stage, userID(), registry, []string{"sh", "-c", install})
	_, runErr := d.Output(ictx, args)
	cleanup(d, name)
	if runErr != nil {
		return fmt.Errorf("install: %w", runErr)
	}
	return nil
}

// Run replays each target's write route in a fresh app and probe pair on
// its own internal network, then removes everything it created.
func Run(ctx context.Context, dir string, d Docker, targets []Target) ([]Outcome, error) {
	if err := statedir.Check(dir); err != nil {
		return nil, err
	}
	pkg, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil, fmt.Errorf("read package.json: %w", err)
	}
	if !IsExpress(pkg) {
		return nil, ErrUnsupported
	}
	base, err := sandboxBase(dir)
	if err != nil {
		return nil, err
	}
	stage := filepath.Join(base, "app")
	if _, err := os.Stat(filepath.Join(stage, "node_modules")); err != nil {
		return nil, fmt.Errorf("no installed dependencies in %s: run `redgreen sandbox install` first", stage)
	}
	start, err := startCommand(stage)
	if err != nil {
		return nil, err
	}

	var outs []Outcome
	var cleanupErrs []string
	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			return outs, err
		}
		o := Outcome{FindingID: t.FindingID, Path: t.Path, Line: t.Line, Verdict: proof.VerdictInconclusive}
		line, err := sourceLine(dir, t.Path, t.Line)
		if err != nil {
			o.Evidence = "could not read the flagged line: " + err.Error()
			outs = append(outs, o)
			continue
		}
		route, ok := ParseRoute(line)
		if !ok {
			o.Evidence = "no plain write route on the flagged line, so nothing was replayed"
			outs = append(outs, o)
			continue
		}
		o.Method, o.Route = route.Method, route.Path

		obs, cleanupErr := replay(ctx, base, stage, start, route, d)
		if cleanupErr != nil {
			cleanupErrs = append(cleanupErrs, cleanupErr.Error())
		}
		o.Verdict, o.Evidence = Judge(obs)
		outs = append(outs, o)
	}
	if len(cleanupErrs) > 0 {
		return outs, fmt.Errorf("cleanup: %s", strings.Join(cleanupErrs, "; "))
	}
	return outs, nil
}

// replay starts the app on a fresh internal network, runs the probe, and
// removes the containers and network it created. Cleanup uses its own
// context so a timed-out run still cleans up.
func replay(ctx context.Context, base, stage string, start []string, r Route, d Docker) (obs Observation, cleanupErr error) {
	id, err := randomHex(6)
	if err != nil {
		return Observation{Error: err.Error()}, nil
	}
	netName := "redgreen-sbx-" + id
	appName := netName + "-app"
	probeName := netName + "-probe"
	probeDir := filepath.Join(base, "runs", id)

	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), cleanupWait)
		defer cancel()
		var errs []string
		for _, args := range [][]string{
			{"rm", "-f", appName},
			{"rm", "-f", probeName},
			{"network", "rm", netName},
		} {
			if _, err := d.Output(cctx, args); err != nil && !strings.Contains(err.Error(), "No such") {
				errs = append(errs, err.Error())
			}
		}
		if err := os.RemoveAll(probeDir); err != nil {
			errs = append(errs, err.Error())
		}
		if len(errs) > 0 {
			cleanupErr = errors.New(strings.Join(errs, "; "))
		}
	}()

	rctx, cancel := context.WithTimeout(ctx, targetTimeout)
	defer cancel()

	if _, err := d.Output(rctx, networkCreateArgs(netName)); err != nil {
		return Observation{Error: "create network: " + err.Error()}, nil
	}
	if _, err := d.Output(rctx, appRunArgs(runSpec{
		Name: appName, Network: netName, Stage: stage, UID: userID(), Image: nodeImage,
		Command: start, Env: []string{fmt.Sprintf("PORT=%d", appPort), "HOME=/tmp"},
	})); err != nil {
		return Observation{Error: "start app: " + err.Error()}, nil
	}

	if err := os.MkdirAll(probeDir, 0o700); err != nil {
		return Observation{Error: err.Error()}, nil
	}
	spec, err := json.Marshal(probeSpec{
		Port: appPort, ReadyPath: "/", ReadyTimeoutMs: readyWaitMs,
		Method: r.Method, Path: r.Path, ReadPath: r.Path,
	})
	if err != nil {
		return Observation{Error: err.Error()}, nil
	}
	if err := os.WriteFile(filepath.Join(probeDir, "spec.json"), spec, 0o644); err != nil {
		return Observation{Error: err.Error()}, nil
	}
	if err := os.WriteFile(filepath.Join(probeDir, "probe.js"), []byte(probeJS), 0o644); err != nil {
		return Observation{Error: err.Error()}, nil
	}

	out, err := d.Output(rctx, probeRunArgs(runSpec{
		Name: probeName, Network: netName, Stage: probeDir, UID: userID(), Image: nodeImage,
		Command: []string{"node", "/probe/probe.js"},
	}))
	if err != nil {
		return Observation{Error: "probe: " + err.Error()}, nil
	}
	res, err := parseProbe(out)
	if err != nil {
		return Observation{Error: err.Error()}, nil
	}
	return res.observation(), nil
}

// parseProbe reads the last non-empty line of the probe output.
func parseProbe(out []byte) (probeResult, error) {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var res probeResult
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &res); err != nil {
		return res, fmt.Errorf("could not read probe output: %w", err)
	}
	return res, nil
}

func cleanup(d Docker, name string) {
	cctx, cancel := context.WithTimeout(context.Background(), cleanupWait)
	defer cancel()
	_, _ = d.Output(cctx, []string{"rm", "-f", name})
}

// startCommand uses the app's own start script, or runs its main file.
func startCommand(stage string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(stage, "package.json"))
	if err != nil {
		return nil, err
	}
	var pkg struct {
		Main    string            `json:"main"`
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, fmt.Errorf("parse package.json: %w", err)
	}
	if s := strings.TrimSpace(pkg.Scripts["start"]); s != "" {
		return []string{"sh", "-c", s}, nil
	}
	if pkg.Main != "" {
		return []string{"node", pkg.Main}, nil
	}
	for _, entry := range []string{"index.js", "server.js", "app.js"} {
		if _, err := os.Stat(filepath.Join(stage, entry)); err == nil {
			return []string{"node", entry}, nil
		}
	}
	return nil, errors.New("no start script, main field or index.js/server.js/app.js to run")
}

// sourceLine returns one line of a project file. It refuses paths that
// leave the project and any link on the way to the file.
func sourceLine(dir, rel string, line int) (string, error) {
	rel = strings.TrimPrefix(strings.TrimPrefix(rel, "/src/"), "./")
	data, err := projectfile.ReadRegular(dir, rel)
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(data), "\n")
	if line < 1 || line > len(lines) {
		return "", fmt.Errorf("line %d is outside %s", line, rel)
	}
	return lines[line-1], nil
}

func newName(kind string) (string, error) {
	id, err := randomHex(6)
	if err != nil {
		return "", err
	}
	return "redgreen-sbx-" + id + "-" + kind, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// sandboxBase is where the staged copy and probe directories live. It is
// outside the project, so the project's .redgreen stays under statedir's
// symlink guard, and the staged copy (which holds npm's links) never lands there.
func sandboxBase(dir string) (string, error) {
	root := os.Getenv("REDGREEN_CACHE_DIR")
	if root == "" {
		c, err := os.UserCacheDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(c, "redgreen")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(root, "sandbox", hex.EncodeToString(sum[:])[:16]), nil
}

// userID runs containers as the invoking user, never root.
func userID() string {
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 {
		uid, gid = 65534, 65534
	}
	return fmt.Sprintf("%d:%d", uid, gid)
}

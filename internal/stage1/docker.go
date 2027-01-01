package stage1

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Mount is a bind mount into the container. Source must be an absolute
// host path; the runner only ever mounts the scan target read-only and
// a fresh scratch dir writable at /out.
type Mount struct {
	Source   string
	Target   string
	ReadOnly bool
}

// RunOptions describes one container invocation.
type RunOptions struct {
	Image   string
	Args    []string
	Mounts  []Mount
	Network bool     // false runs with --network none
	Env     []string // explicit KEY=value pairs only; nothing is inherited
}

// DockerClient is the seam between the runner and the docker CLI so
// tests never need a daemon.
type DockerClient interface {
	// ImageDigest returns the repo digest (or image id when the image
	// was built locally) of a local image, pulling it when absent.
	ImageDigest(ctx context.Context, image string) (string, error)
	// Run starts a container and waits for it to exit. A non-nil error
	// means the container failed or exited non-zero; scanners that exit
	// non-zero on findings still produce usable output in /out.
	Run(ctx context.Context, opts RunOptions) error
}

// ErrNoDocker is wrapped in every error the CLI client produces when
// the docker binary itself cannot be executed, so callers can tell
// "docker missing" apart from "container failed".
var ErrNoDocker = errors.New("docker not available")

type cliDocker struct {
	bin  string
	user string // uid:gid passed to --user; never root

	mu       sync.Mutex
	checked  bool  // the daemon check has run and its result is in checkErr
	checkErr error // why the daemon could not be used, if it could not
}

// DaemonErr reports why the Docker daemon could not be used. It is nil when
// no check ran or the daemon answered.
func DaemonErr(d DockerClient) error {
	c, ok := d.(*cliDocker)
	if !ok {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.checkErr
}

// ready checks the daemon once, before the first call that needs it. A scan
// served entirely from the cache never gets here. A check cut short by the
// caller's context is not recorded.
func (d *cliDocker) ready(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.checked {
		return d.checkErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err := exec.CommandContext(ctx, d.bin, "info").Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	d.checked = true
	if err != nil {
		d.checkErr = fmt.Errorf("docker info: %w", err)
		if errors.Is(err, exec.ErrNotFound) {
			d.checkErr = fmt.Errorf("%w: %w", ErrNoDocker, d.checkErr)
		}
	}
	return d.checkErr
}

// NewDocker returns a DockerClient backed by the docker CLI. The
// container runs as the invoking user so /out stays writable without
// ever running as root.
func NewDocker() DockerClient {
	return &cliDocker{
		bin:  "docker",
		user: fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
	}
}

// Resource limits shared by every scanner: enough for a filesystem
// scan, small enough that a runaway rule cannot stall the machine.
const (
	memoryLimit = "2g"
	cpuLimit    = "2"
	pidsLimit   = "256"
)

func (d *cliDocker) ImageDigest(ctx context.Context, image string) (string, error) {
	// A reference pinned by digest names its content, so it needs no lookup.
	if strings.Contains(image, "@sha256:") {
		return image, nil
	}
	if err := d.ready(ctx); err != nil {
		return "", err
	}
	digest, err := d.inspect(ctx, image)
	if err != nil {
		if err := d.pull(ctx, image); err != nil {
			return "", err
		}
		return d.inspect(ctx, image)
	}
	return digest, nil
}

func (d *cliDocker) inspect(ctx context.Context, image string) (string, error) {
	out, err := exec.CommandContext(ctx, d.bin,
		"image", "inspect", "--format", "{{index .RepoDigests 0}}{{if not .RepoDigests}}{{.Id}}{{end}}",
		image).Output()
	if err != nil {
		return "", err
	}
	digest := strings.TrimSpace(string(out))
	if digest == "" {
		return "", fmt.Errorf("no digest for image %s", image)
	}
	return digest, nil
}

func (d *cliDocker) pull(ctx context.Context, image string) error {
	cmd := exec.CommandContext(ctx, d.bin, "pull", image)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker pull %s: %w: %s", image, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (d *cliDocker) Run(ctx context.Context, opts RunOptions) error {
	if err := d.ready(ctx); err != nil {
		return err
	}
	// A unique name lets a cancelled run remove its own container. Killing
	// the docker client does not stop the container it started.
	name := newContainerName()
	args := []string{
		"run", "--rm", "--name", name,
		"--user", d.user,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp",
		"--memory", memoryLimit,
		"--cpus", cpuLimit,
		"--pids-limit", pidsLimit,
	}
	if !opts.Network {
		args = append(args, "--network", "none")
	}
	for _, e := range opts.Env {
		args = append(args, "-e", e)
	}
	for _, m := range opts.Mounts {
		args = append(args, mountArgs(m)...)
	}
	args = append(args, opts.Image)
	args = append(args, opts.Args...)

	cmd := exec.CommandContext(ctx, d.bin, args...)
	if _, err := exec.LookPath(d.bin); err != nil {
		return fmt.Errorf("%w: %v", ErrNoDocker, err)
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		d.remove(name)
	}
	if err != nil {
		return fmt.Errorf("docker run %s: %w: %s", opts.Image, err, lastLines(out, 5))
	}
	return nil
}

// mountArgs is the docker flag for one mount. A colon in a file name would
// split the -v form, so such a mount is written with --mount, whose fields
// are CSV.
func mountArgs(m Mount) []string {
	if !strings.Contains(m.Source+m.Target, ":") {
		spec := m.Source + ":" + m.Target
		if m.ReadOnly {
			spec += ":ro"
		}
		return []string{"-v", spec}
	}
	fields := []string{"type=bind", "source=" + m.Source, "target=" + m.Target}
	if m.ReadOnly {
		fields = append(fields, "readonly")
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(fields) // a strings.Builder does not fail
	w.Flush()
	return []string{"--mount", strings.TrimSuffix(b.String(), "\n")}
}

// remove force-deletes the one container called name. It runs on a fresh
// context because the run's own context is already done.
func (d *cliDocker) remove(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), removeTimeout)
	defer cancel()
	_ = exec.CommandContext(ctx, d.bin, "rm", "-f", name).Run()
}

const removeTimeout = 30 * time.Second

// newContainerName returns a random name for one scanner container.
func newContainerName() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return "redgreen-" + hex.EncodeToString(b)
}

// lastLines keeps the tail of a container's output. Progress bars
// redraw with carriage returns, so those count as line breaks too.
func lastLines(out []byte, n int) string {
	text := strings.ReplaceAll(string(out), "\r", "\n")
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

package stage1

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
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
	args := []string{
		"run", "--rm",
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
		spec := m.Source + ":" + m.Target
		if m.ReadOnly {
			spec += ":ro"
		}
		args = append(args, "-v", spec)
	}
	args = append(args, opts.Image)
	args = append(args, opts.Args...)

	cmd := exec.CommandContext(ctx, d.bin, args...)
	if _, err := exec.LookPath(d.bin); err != nil {
		return fmt.Errorf("%w: %v", ErrNoDocker, err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker run %s: %w: %s", opts.Image, err, lastLines(out, 5))
	}
	return nil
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

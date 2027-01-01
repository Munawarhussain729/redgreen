package sandbox

// Image is pinned to a major line so the sandbox does not drift silently.
const nodeImage = "node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400"

const (
	appPort       = 3000
	appMemory     = "512m"
	installMemory = "1g"
	cpuLimit      = "1"
	pidsLimit     = "128"
)

// runSpec describes one container. Stage is a host directory: mounted
// read-only at /app for the app and at /probe for the probe.
type runSpec struct {
	Name    string
	Network string
	Stage   string
	UID     string
	Image   string
	Command []string
	Env     []string
}

// hardening is the flag set every sandbox container gets. Nothing is
// inherited from the host: no env, no capabilities, no devices, no socket.
func hardening(uid, tmpfs, memory string) []string {
	return []string{
		"--user", uid,
		"--read-only",
		"--tmpfs", tmpfs,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--memory", memory,
		"--cpus", cpuLimit,
		"--pids-limit", pidsLimit,
	}
}

func appRunArgs(s runSpec) []string {
	args := append([]string{"run"}, hardening(s.UID, "/tmp:noexec,nosuid,size=64m", appMemory)...)
	args = append(args,
		"-d", "--name", s.Name,
		"--network", s.Network, "--network-alias", "app",
		"--stop-timeout", "1")
	for _, e := range s.Env {
		args = append(args, "-e", e)
	}
	args = append(args, "-v", s.Stage+":/app:ro", "-w", "/app", s.Image)
	return append(args, s.Command...)
}

func probeRunArgs(s runSpec) []string {
	args := append([]string{"run"}, hardening(s.UID, "/tmp:noexec,nosuid,size=16m", appMemory)...)
	args = append(args,
		"--rm", "--name", s.Name, "--network", s.Network,
		"-v", s.Stage+":/probe:ro", "-w", "/probe")
	return append(append(args, s.Image), s.Command...)
}

// installRunArgs runs npm in a writable copy. It joins the default bridge
// network because the registry has to be reachable; this is the only
// container in the sandbox with outside network access. A non-empty registry
// is set as npm's registry.
func installRunArgs(name, stage, uid, registry string, command []string) []string {
	args := append([]string{"run"}, hardening(uid, "/tmp:nosuid,size=256m", installMemory)...)
	args = append(args,
		"--rm", "--name", name,
		"-e", "HOME=/tmp", "-e", "npm_config_cache=/tmp/npm", "-e", "npm_config_update_notifier=false")
	if registry != "" {
		args = append(args, "-e", "npm_config_registry="+registry)
	}
	args = append(args, "-v", stage+":/app", "-w", "/app", nodeImage)
	return append(args, command...)
}

// networkCreateArgs makes a network with no route out of the host's
// network, so containers attached to it can reach each other and nothing else.
func networkCreateArgs(name string) []string {
	return []string{"network", "create", "--internal", "--driver", "bridge",
		"--label", "redgreen.sandbox=true", name}
}

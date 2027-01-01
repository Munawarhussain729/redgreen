package sandbox

import (
	"strings"
	"testing"
)

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func TestAppRunArgsHardening(t *testing.T) {
	args := appRunArgs(runSpec{
		Name:    "redgreen-sbx-abc-app",
		Network: "redgreen-sbx-abc",
		Stage:   "/Users/x/proj/.redgreen/sandbox/app",
		UID:     "501:20",
		Image:   nodeImage,
		Command: []string{"sh", "-c", "node server.js"},
		Env:     []string{"PORT=3000", "HOME=/tmp"},
	})
	if args[0] != "run" {
		t.Fatalf("first argument must be the run subcommand: %v", args)
	}
	mustHave := []string{"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
		"--memory", "--cpus", "--pids-limit", "--network", "--network-alias", "app", "--user", "501:20"}
	for _, m := range mustHave {
		if !hasArg(args, m) {
			t.Fatalf("missing %q in %v", m, args)
		}
	}
	joined := strings.Join(args, " ")
	for _, bad := range []string{"--privileged", "docker.sock", "--network host", "--cap-add", ":rw", "--user 0", "--user root", "--device"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("args contain %q: %s", bad, joined)
		}
	}
	if !hasArg(args, "/Users/x/proj/.redgreen/sandbox/app:/app:ro") {
		t.Fatalf("stage not mounted read-only: %v", args)
	}
	// Only explicit env pairs may reach the container.
	envCount := 0
	for i, a := range args {
		if a == "-e" {
			envCount++
			if args[i+1] != "PORT=3000" && args[i+1] != "HOME=/tmp" {
				t.Fatalf("unexpected env %q", args[i+1])
			}
		}
	}
	if envCount != 2 {
		t.Fatalf("env count = %d, want 2", envCount)
	}
}

func TestInstallRunArgsUseDefaultNetworkAndNoScripts(t *testing.T) {
	args := installRunArgs("n", "/s", "1:1", "", []string{"sh", "-c", "npm ci --ignore-scripts"})
	if args[0] != "run" || hasArg(args, "--network") {
		t.Fatalf("install must be a run on the default network: %v", args)
	}
	if !hasArg(args, "/s:/app") {
		t.Fatalf("install needs the writable staging copy: %v", args)
	}
}

func TestNetworkCreateIsInternal(t *testing.T) {
	args := networkCreateArgs("redgreen-sbx-abc")
	if !hasArg(args, "--internal") {
		t.Fatalf("network is not internal: %v", args)
	}
}

func TestProbeRunArgsReadOnlyProbeDir(t *testing.T) {
	args := probeRunArgs(runSpec{Name: "p", Network: "n", Stage: "/probe-dir", UID: "1:1", Image: nodeImage,
		Command: []string{"node", "/probe/probe.js"}})
	if !hasArg(args, "/probe-dir:/probe:ro") {
		t.Fatalf("probe dir not read-only: %v", args)
	}
	if args[0] != "run" {
		t.Fatalf("probe must start with run: %v", args)
	}
	if hasArg(args, "-d") {
		t.Fatalf("probe must run in the foreground: %v", args)
	}
}

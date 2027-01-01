package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// builtBinary builds redgreen once for a test and returns the path to it,
// named the way the platform names a program.
func builtBinary(t *testing.T) string {
	t.Helper()
	name := "redgreen"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(t.TempDir(), name)
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// --help is a request for usage, not a usage error, so it exits 0.
func TestHelpExitsZero(t *testing.T) {
	bin := builtBinary(t)
	for _, arg := range []string{"--help", "-h"} {
		out, err := exec.Command(bin, arg).Output()
		if err != nil {
			t.Fatalf("redgreen %s: %v (want exit 0)", arg, err)
		}
		if !strings.HasPrefix(string(out), "usage: redgreen") {
			t.Errorf("redgreen %s stdout = %q, want usage text", arg, out)
		}
	}
}

// Every command answers -h and --help with its own usage on stdout, and exits 0.
func TestEveryCommandHasHelp(t *testing.T) {
	bin := builtBinary(t)
	for _, command := range [][]string{
		{"scan"},
		{"triage"},
		{"prove"},
		{"lock"},
		{"report"},
		{"baseline"},
		{"check"},
		{"sandbox"},
		{"sandbox", "install"},
		{"sandbox", "run"},
		{"mcp"},
		{"version"},
	} {
		want := "usage: redgreen " + strings.Join(command, " ")
		for _, help := range []string{"-h", "--help"} {
			args := append(append([]string{}, command...), help)
			out, err := exec.Command(bin, args...).Output()
			if err != nil {
				t.Fatalf("redgreen %s: %v (want exit 0)", strings.Join(args, " "), err)
			}
			if !strings.HasPrefix(string(out), want) {
				t.Errorf("redgreen %s stdout = %q, want it to start with %q", strings.Join(args, " "), out, want)
			}
		}
	}
}

// `redgreen help` says what `redgreen --help` says, and exits 0.
func TestHelpCommandPrintsTheUsage(t *testing.T) {
	bin := builtBinary(t)
	out, err := exec.Command(bin, "help").Output()
	if err != nil {
		t.Fatalf("redgreen help: %v (want exit 0)", err)
	}
	if !strings.HasPrefix(string(out), "usage: redgreen scan") {
		t.Errorf("redgreen help stdout = %q, want the usage text", out)
	}
}

// Asking for help is not a mistake, but a wrong argument still is.
func TestMistakesStillExitTwo(t *testing.T) {
	bin := builtBinary(t)
	for _, args := range [][]string{
		{"prove"},
		{"scan", "--no-such-flag"},
		{"sandbox", "install"},
		{"no-such-command"},
	} {
		err := exec.Command(bin, args...).Run()
		exit, ok := err.(*exec.ExitError)
		if !ok || exit.ExitCode() != 2 {
			t.Errorf("redgreen %s: err = %v, want exit 2", strings.Join(args, " "), err)
		}
	}
}

// Commands that take options explain each of them, on stdout.
func TestHelpExplainsOptions(t *testing.T) {
	bin := builtBinary(t)
	for command, wants := range map[string][]string{
		"scan":     {"time limit for each scanner"},
		"baseline": {"time limit for each scanner"},
		"triage":   {"--allow-remote-ollama", "findings then leave this machine"},
		"mcp":      {"which runs the shell scripts", "time limit for each saved test"},
	} {
		for _, help := range []string{"-h", "-help", "--help"} {
			out, err := exec.Command(bin, command, help).Output()
			if err != nil {
				t.Fatalf("redgreen %s %s: %v (want exit 0)", command, help, err)
			}
			for _, want := range append(wants, "usage: redgreen "+command) {
				if !strings.Contains(string(out), want) {
					t.Errorf("redgreen %s %s does not say %q:\n%s", command, help, want, out)
				}
			}
		}
	}
}

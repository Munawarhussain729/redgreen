package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/stage1"
)

// With no docker binary on PATH every scanner is unavailable. The scan must
// fail with an actionable Docker message and leave the previous report in place.
func TestScanFailsWhenScannersUnavailableKeepsReport(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	out := filepath.Join(dir, ".redgreen", "findings.sarif")
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatal(err)
	}
	const previous = "previous report"
	if err := os.WriteFile(out, []byte(previous), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := scanDir(context.Background(), dir)
	if err == nil {
		t.Fatal("scan with no scanners available returned nil error")
	}
	if !strings.Contains(err.Error(), "docker info") || !strings.Contains(err.Error(), "previous report kept") || strings.Contains(err.Error(), "gitleaks did not run") {
		t.Errorf("expected one Docker diagnostic and preserved-report notice: %v", err)
	}

	got, readErr := os.ReadFile(out)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != previous {
		t.Errorf("previous report overwritten: %q", got)
	}
}

// The MCP tool shares scanDir, so it must fail the same way.
func TestMCPScanFailsWhenScannersUnavailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	if _, err := toolScan(stage1.DefaultToolTimeout)(context.Background(), dir, nil); err == nil {
		t.Fatal("MCP scan with no scanners available returned nil error")
	}
	if _, err := os.Stat(filepath.Join(dir, ".redgreen", "findings.sarif")); !os.IsNotExist(err) {
		t.Fatalf("MCP scan wrote a report on failure: stat err=%v", err)
	}
}

func TestScanDockerDiagnosticOnFirstRun(t *testing.T) {
	for _, installed := range []bool{false, true} {
		name := "missing"
		if installed {
			name = "stopped"
		}
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			if installed {
				// Model a stopped daemon without running Docker or a scanner.
				calls := filepath.Join(bin, "calls")
				t.Setenv("DOCKER_TEST_CALLS", calls)
				script := "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$DOCKER_TEST_CALLS\"\nexit 1\n"
				if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			dir := t.TempDir()
			_, err := scanDir(context.Background(), dir)
			if err == nil || !strings.Contains(err.Error(), "docker info") || strings.Contains(err.Error(), "previous report kept") || strings.Contains(err.Error(), "did not run") {
				t.Fatalf("expected one actionable Docker diagnostic without report notice, got %v", err)
			}
			if installed {
				calls, err := os.ReadFile(filepath.Join(bin, "calls"))
				if err != nil || string(calls) != "info\n" {
					t.Fatalf("expected one Docker call, got %q: %v", calls, err)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, ".redgreen", "findings.sarif")); !os.IsNotExist(err) {
				t.Fatalf("unexpected report: %v", err)
			}
		})
	}
}

func TestScanCancellationIsNotDockerUnavailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := scanDir(ctx, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "context canceled") || strings.Contains(err.Error(), "docker info") {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestIncompleteScannerErrorKeepsToolDetailsAndReportsOnlyExistingFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "findings.sarif")
	skips := []stage1.Skip{{Tool: "trivy", Reason: "image unavailable"}}
	got := incompleteError(out, skips).Error()
	if got != "scan incomplete: trivy did not run: image unavailable" {
		t.Fatalf("first scan: %s", got)
	}
	if err := os.WriteFile(out, []byte("previous"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = incompleteError(out, skips).Error()
	if got != "scan incomplete, previous report kept: trivy did not run: image unavailable" {
		t.Fatalf("subsequent scan: %s", got)
	}
}

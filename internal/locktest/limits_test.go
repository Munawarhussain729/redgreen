package locktest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestShellExecutorReportsDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, _, err := shellExecutor(ctx, t.TempDir(), []string{"sh", "-c", "exec sleep 1"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline reported as successful script execution: %v", err)
	}
}

func TestShellExecutorReportsOutputLimit(t *testing.T) {
	_, out, err := shellExecutor(context.Background(), t.TempDir(), []string{"sh", "-c", "dd if=/dev/zero bs=1024 count=128 2>/dev/null"})
	if err == nil || !strings.Contains(err.Error(), "output limit") {
		t.Fatalf("output limit was not reported: %v; %d bytes captured", err, len(out))
	}
	if len(out) > 64*1024 {
		t.Fatalf("captured %d bytes, want at most 65536", len(out))
	}
}

// Both streams share one budget; an exact limit is allowed. Ordinary red
// exit statuses must remain normal test results, not executor failures.
func TestShellWithLimitsCombinedOutput(t *testing.T) {
	dir := t.TempDir()
	code, out, err := shellWithLimits(context.Background(), dir, []string{"sh", "-c", "printf abcd; printf efgh >&2; exit 7"}, time.Second, 8)
	if code != 7 || out != "abcdefgh" || err != nil {
		t.Fatalf("exact output limit changed ordinary exit: code=%d out=%q err=%v", code, out, err)
	}
	_, out, err = shellWithLimits(context.Background(), dir, []string{"sh", "-c", "printf abcd; printf efghi >&2"}, time.Second, 8)
	if err == nil || !strings.Contains(err.Error(), "output limit") || out != "abcdefgh" {
		t.Fatalf("combined output not limited: out=%q err=%v", out, err)
	}
}

func TestShellWithLimitsStopsChildren(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("process-group cancellation on supported operating systems")
	}
	dir := t.TempDir()
	// Even without cancellation, the fixture is finite and writes only
	// inside its temporary directory.
	_, _, err := shellWithLimits(context.Background(), dir,
		[]string{"sh", "-c", "(sleep 1; touch marker) & wait"}, 100*time.Millisecond, 1024)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want deadline", err)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(dir, "marker")); !os.IsNotExist(err) {
		t.Fatalf("child survived command timeout: %v", err)
	}
}

func TestVerifyNamesLimitedTestAndKeepsState(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, testsDir), 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(testsDir, "too-chatty.sh")
	if err := os.WriteFile(filepath.Join(dir, path), []byte("dd if=/dev/zero bs=1024 count=128 2>/dev/null\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeState(dir, []Saved{{FindingID: "example", Path: path, State: StateGreen}}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRunner(nil).Verify(context.Background(), dir); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "output limit") {
		t.Fatalf("limited test was not named: %v", err)
	}
	states, err := readState(dir)
	if err != nil || len(states) != 1 || states[0].State != StateGreen {
		t.Fatalf("execution failure overwrote saved evidence: %+v, %v", states, err)
	}
}

// A user's Ctrl-C cancels the parent context. It is not a time limit.
func TestShellWithLimitsReportsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := shellWithLimits(ctx, t.TempDir(), []string{"sh", "-c", "exec sleep 1"}, time.Minute, 1024)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if strings.Contains(err.Error(), "time limit") || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("cancellation reported as a time limit: %v", err)
	}
}

func TestVerifyHonoursTestTimeout(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, testsDir), 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(testsDir, "slow.sh")
	if err := os.WriteFile(filepath.Join(dir, path), []byte("sleep 5\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeState(dir, []Saved{{FindingID: "example", Path: path, State: StateRed}}); err != nil {
		t.Fatal(err)
	}
	_, err := NewRunnerWithTimeout(nil, 200*time.Millisecond).Verify(context.Background(), dir)
	if err == nil || !strings.Contains(err.Error(), "time limit 200ms") {
		t.Fatalf("test timeout not applied: %v", err)
	}
}

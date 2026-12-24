package main

import (
	"context"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/adapter"
	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/progress"
	"github.com/Munawarhussain729/redgreen/internal/stage1"
	"github.com/Munawarhussain729/redgreen/internal/triage"
)

type quietAdapter struct{}

func (quietAdapter) Name() string                    { return "claude" }
func (quietAdapter) Available(context.Context) error { return nil }
func (quietAdapter) Run(context.Context, adapter.Request) (adapter.Response, error) {
	return adapter.Response{Text: `{"findings":[]}`}, nil
}

type noImages struct{ stage1.DockerClient }

func (noImages) ImageDigest(context.Context, string) (string, error) {
	return "", context.Canceled
}

func TestScanAndTriageReportSteps(t *testing.T) {
	var w strings.Builder
	ctx := progress.With(context.Background(), &w)
	dir := t.TempDir()
	if _, err := stage1.NewRunner(noImages{}, stage1.NewCache(dir)).Run(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := triage.Run(ctx, quietAdapter{}, make([]finding.Finding, 6), triage.Options{BatchSize: 5, MaxCalls: 20}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"scan: [1/5] ", "scan: [5/5] ", " skipped (", "triage: claude batch 1/2...", "triage: claude batch 2/2 done ("} {
		if !strings.Contains(w.String(), want) {
			t.Errorf("missing %q in:\n%s", want, w.String())
		}
	}
}

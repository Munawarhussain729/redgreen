package generator

import (
	"context"
	"fmt"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

type pattern struct{}

func (pattern) Supports(r proof.Reproducer) bool { return r.Kind == "pattern" }

func (g pattern) Generate(_ context.Context, dir string, f finding.Finding, res proof.Result) (locktest.Test, error) {
	r := parseRecipe(*res.Reproducer)
	if r.path == "" {
		r.path = f.Location.Path
	}
	if r.path == "" {
		return locktest.Test{}, fmt.Errorf("finding %s: pattern has no file", f.ID)
	}
	if r.pattern == "" {
		r.pattern = f.RuleID
	}
	if r.pattern == "" {
		return locktest.Test{}, fmt.Errorf("finding %s: pattern has no construct", f.ID)
	}
	expected := fmt.Sprintf("construct still present: %s", strings.TrimSpace(r.pattern))
	content := presentScript(f.ID, "pattern", r.path, r.pattern, allowedMatches(dir, r.path, r.pattern, r.rank), matchesElsewhere(dir, r.path, r.pattern), res.Reproducer.Command, expected)
	t := locktest.Test{
		Path:    testName(f, "pattern"),
		Content: []byte(content),
	}
	t.RunCmd = runCmd(t)
	return t, nil
}

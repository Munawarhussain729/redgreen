package generator

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

type secretRegex struct{}

func (secretRegex) Supports(r proof.Reproducer) bool { return r.Kind == "secret-regex" }

func (g secretRegex) Generate(_ context.Context, dir string, f finding.Finding, res proof.Result) (locktest.Test, error) {
	r := parseRecipe(*res.Reproducer)
	if r.path == "" {
		return locktest.Test{}, fmt.Errorf("finding %s: secret-regex has no file", f.ID)
	}
	if r.pattern == "" {
		return locktest.Test{}, fmt.Errorf("finding %s: secret-regex has no pattern", f.ID)
	}
	if _, err := regexp.Compile(r.pattern); err != nil {
		return locktest.Test{}, fmt.Errorf("finding %s: secret-regex pattern: %w", f.ID, err)
	}
	expected := fmt.Sprintf("still present: %s", strings.TrimSpace(r.pattern))
	content := presentScript(f.ID, "secret-regex", r.path, r.pattern, allowedMatches(dir, r.path, r.pattern, r.rank), matchesElsewhere(dir, r.path, r.pattern), res.Reproducer.Command, expected)
	t := locktest.Test{
		Path:    testName(f, "secret-regex"),
		Content: []byte(content),
		RunCmd:  nil,
	}
	t.RunCmd = runCmd(t)
	return t, nil
}

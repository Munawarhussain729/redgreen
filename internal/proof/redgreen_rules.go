package proof

import (
	"context"
	"fmt"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// redgreenRule returns the part of an opengrep rule id that follows
// redgreen's own prefix, such as "auth.nextjs-write-without-check". Rule
// ids from the registry ruleset return "".
func redgreenRule(ruleID string) string {
	i := strings.Index(ruleID, "redgreen.")
	if i < 0 {
		return ""
	}
	return ruleID[i+len("redgreen."):]
}

// suspectOracle takes the auth rules in redgreen's opengrep ruleset. Those
// rules see a route that writes data with no visible session or owner
// check. Whether the request succeeds depends on middleware, proxies and
// runtime state that no static read can settle, so the verdict is never
// confirmed. The finding stays inconclusive and is reported as suspected.
type suspectOracle struct{}

func (suspectOracle) Name() string { return "suspect" }

func (suspectOracle) Supports(f finding.Finding) bool {
	return f.Tool == "opengrep" && strings.HasPrefix(redgreenRule(f.RuleID), "auth.")
}

func (o suspectOracle) Prove(ctx context.Context, dir string, f finding.Finding) (Result, error) {
	res := Result{FindingID: f.ID, Oracle: o.Name(), Verdict: VerdictInconclusive}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	res.Evidence = fmt.Sprintf("suspected: %s sees a write at %s:%d with no visible session or owner check; "+
		"a static rule cannot show that the request succeeds or that middleware does not enforce the check",
		f.RuleID, f.Location.Path, f.Location.StartLine)
	return res, nil
}

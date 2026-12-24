package triage

import (
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func TestIsSecretFindingByRule(t *testing.T) {
	csrf := finding.Finding{Tool: "opengrep", RuleID: "javascript.express.express-check-csurf-middleware-usage",
		Message: "Ensure you use csurf to set a CSRF token."}
	if isSecretFinding(csrf) {
		t.Error("a message mentioning a token is not a secret finding")
	}
	for _, f := range []finding.Finding{
		{Tool: "gitleaks", RuleID: "generic-api-key"},
		{Tool: "opengrep", RuleID: "rules.redgreen.secrets.hardcoded-credential"},
		{Tool: "trivy", RuleID: "github-pat"},
		{Tool: "trivy", RuleID: "aws-access-key-id"},
		{Tool: "trivy", RuleID: "stripe-secret-token"},
		{Tool: "opengrep", RuleID: "generic.private-key.detected"},
	} {
		if !isSecretFinding(f) {
			t.Errorf("%s %s should be a secret finding", f.Tool, f.RuleID)
		}
	}
}

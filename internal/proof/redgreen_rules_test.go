package proof

import (
	"context"
	"strings"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// fakeSecret joins its parts so no real-looking credential sits in source.
func fakeSecret() string {
	return strings.Join([]string{"Tr0ub", "4dor!", "91Xk#", "mQ2"}, "")
}

func opengrepFinding(ruleID, path string, line int) finding.Finding {
	return finding.Finding{
		ID:       "f-rg",
		Tool:     "opengrep",
		RuleID:   ruleID,
		Message:  ruleID,
		Location: finding.Location{Path: path, StartLine: line},
	}
}

// Routes that write with no visible check are static guesses. Whatever
// the code looks like, the auth rules must never produce a confirmed verdict.
func TestSuspectAuthRulesNeverConfirm(t *testing.T) {
	rules := []string{
		"redgreen.auth.nextjs-write-without-check",
		"rules.redgreen.auth.express-write-without-check",
		"rules.redgreen.auth.express-middleware-write-without-check",
	}
	sources := map[string][]string{
		"app/api/orders/[id]/route.ts": {
			"import { prisma } from \"@/lib/db\";",
			"",
			"export async function DELETE(req: Request, { params }: { params: { id: string } }) {",
			"  await prisma.order.delete({ where: { id: params.id } });",
			"  return new Response(null, { status: 204 });",
			"}",
		},
		"server.js": {
			"app.delete(\"/orders/:id\", (req, res) => {",
			"  db.order.delete({ where: { id: req.params.id } });",
			"  res.sendStatus(204);",
			"});",
		},
	}
	for _, rule := range rules {
		for path, lines := range sources {
			dir := t.TempDir()
			writeSource(t, dir, path, lines...)
			f := opengrepFinding(rule, path, 4)
			if !(suspectOracle{}).Supports(f) {
				t.Fatalf("%s: suspect oracle does not take the rule", rule)
			}
			res, err := suspectOracle{}.Prove(context.Background(), dir, f)
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict == VerdictConfirmed {
				t.Fatalf("%s on %s: auth rule confirmed; a static rule cannot prove the request succeeds", rule, path)
			}
			if res.Verdict != VerdictInconclusive {
				t.Fatalf("%s on %s: verdict = %s want inconclusive", rule, path, res.Verdict)
			}
			if !strings.HasPrefix(res.Evidence, "suspected:") {
				t.Fatalf("evidence %q does not say suspected", res.Evidence)
			}
			if res.Reproducer != nil {
				t.Fatalf("suspected finding must not carry a lock reproducer")
			}
		}
	}
}

func TestSuspectOracleOnlyTakesAuthRules(t *testing.T) {
	for _, rule := range []string{
		"rules.redgreen.injection.sql-string-concat",
		"rules.redgreen.secrets.hardcoded-credential",
		"rules.redgreen.dockerfile.healthcheck-none",
		"javascript.express.security.audit.express-check-csurf-middleware-usage",
	} {
		if (suspectOracle{}).Supports(opengrepFinding(rule, "x.js", 1)) {
			t.Errorf("suspect oracle takes %s", rule)
		}
	}
}

func TestRedgreenHealthcheckNoneRule(t *testing.T) {
	tests := []struct {
		name    string
		lines   []string
		verdict Verdict
	}{
		{name: "disabled", lines: []string{"FROM node:22-alpine", "HEALTHCHECK NONE", "USER node"}, verdict: VerdictConfirmed},
		{name: "lowercase disabled", lines: []string{"FROM node:22-alpine", "healthcheck none"}, verdict: VerdictConfirmed},
		{name: "enabled", lines: []string{"FROM node:22-alpine", "HEALTHCHECK CMD node health.js", "USER node"}, verdict: VerdictRefuted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSource(t, dir, "Dockerfile.worker", tt.lines...)
			f := opengrepFinding("rules.redgreen.dockerfile.healthcheck-none", "Dockerfile.worker", 2)
			res := NewRunner(Oracles()).proveOne(context.Background(), dir, f)
			if res.Verdict != tt.verdict {
				t.Fatalf("verdict = %s want %s (evidence: %s)", res.Verdict, tt.verdict, res.Evidence)
			}
			if tt.verdict == VerdictConfirmed && (res.Reproducer == nil || res.Reproducer.Kind != "config") {
				t.Fatalf("confirmed healthcheck needs a config reproducer, got %+v", res.Reproducer)
			}
		})
	}
}

func TestRedgreenHardcodedCredentialRule(t *testing.T) {
	literal := "  dbPassword: \"" + fakeSecret() + "\","
	dir := t.TempDir()
	writeSource(t, dir, "settings.js", "module.exports = {", "  port: 3000,", literal, "};")
	f := opengrepFinding("rules.redgreen.secrets.hardcoded-credential", "settings.js", 3)
	res, err := secretOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictConfirmed {
		t.Fatalf("literal password verdict = %s want confirmed (evidence: %s)", res.Verdict, res.Evidence)
	}
	if res.Reproducer == nil || res.Reproducer.Kind != "secret-regex" {
		t.Fatalf("want secret-regex reproducer, got %+v", res.Reproducer)
	}
	if strings.Contains(res.Evidence, fakeSecret()) {
		t.Fatal("evidence leaks the value")
	}
	for _, v := range res.Reproducer.Files {
		if strings.Contains(v, fakeSecret()) {
			t.Fatal("reproducer leaks the value")
		}
	}

	fixed := t.TempDir()
	writeSource(t, fixed, "settings.js", "module.exports = {", "  port: 3000,", "  dbPassword: process.env.DB_PASSWORD,", "};")
	res, err = secretOracle{}.Prove(context.Background(), fixed, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict == VerdictConfirmed {
		t.Fatalf("environment lookup confirmed as a hardcoded secret (evidence: %s)", res.Evidence)
	}
}

func TestRedgreenSQLConcatRule(t *testing.T) {
	concat := "  const rows = await db.query(\"SELECT * FROM products WHERE name = '\" + q + \"'\");"
	param := "  const rows = await db.query(\"SELECT * FROM products WHERE name = $1\", [q]);"
	vulnerable := t.TempDir()
	writeSource(t, vulnerable, "app/api/search/route.ts", "export async function GET(req: Request) {", "  const q = 'x';", concat, "}")
	f := opengrepFinding("rules.redgreen.injection.sql-string-concat", "app/api/search/route.ts", 3)
	f.Properties = map[string]string{"snippet": concat}

	res := NewRunner(Oracles()).proveOne(context.Background(), vulnerable, f)
	if res.Verdict != VerdictConfirmed {
		t.Fatalf("concatenated query verdict = %s want confirmed (evidence: %s)", res.Verdict, res.Evidence)
	}
	if res.Reproducer == nil || res.Reproducer.Kind != "pattern" {
		t.Fatalf("want pattern reproducer, got %+v", res.Reproducer)
	}

	fixed := t.TempDir()
	writeSource(t, fixed, "app/api/search/route.ts", "export async function GET(req: Request) {", "  const q = 'x';", param, "}")
	res = NewRunner(Oracles()).proveOne(context.Background(), fixed, f)
	if res.Verdict != VerdictRefuted {
		t.Fatalf("parameterised query verdict = %s want refuted (evidence: %s)", res.Verdict, res.Evidence)
	}
}

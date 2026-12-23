package proof

import (
	"context"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func cfgFinding(tool, ruleID, path string) finding.Finding {
	return finding.Finding{
		ID:       "f-1",
		Tool:     tool,
		RuleID:   ruleID,
		Message:  ruleID,
		Location: finding.Location{Path: path, StartLine: 1},
	}
}

func TestConfigSupports(t *testing.T) {
	o := configOracle{}
	cases := []struct {
		f    finding.Finding
		want bool
	}{
		{cfgFinding("checkov", "CKV_DOCKER_3", "Dockerfile"), true},
		{cfgFinding("trivy", "DS002", "Dockerfile"), true},
		{cfgFinding("opengrep", "dockerfile.security.missing-user.missing-user", "Dockerfile"), true},
		{cfgFinding("checkov", "CKV_DOCKER_8", "Dockerfile"), true},
		{cfgFinding("opengrep", "dockerfile.security.last-user-is-root.last-user-is-root", "Dockerfile"), true},
		{cfgFinding("checkov", "CKV_DOCKER_2", "Dockerfile"), true},
		{cfgFinding("trivy", "DS026", "Dockerfile"), true},
		{cfgFinding("checkov", "CKV2_GHA_1", ".github/workflows/ci.yml"), true},
		{cfgFinding("trivy", "AVD-GIT-0001", ".github/workflows/ci.yml"), false},
		{cfgFinding("opengrep", "something-else", "Dockerfile"), false},
		{cfgFinding("gitleaks", "CKV_DOCKER_3", "Dockerfile"), false},
	}
	for _, c := range cases {
		if got := o.Supports(c.f); got != c.want {
			t.Fatalf("Supports(%s/%s) = %v want %v", c.f.Tool, c.f.RuleID, got, c.want)
		}
	}
}

var userRules = []struct{ tool, rule string }{
	{"checkov", "CKV_DOCKER_3"},
	{"trivy", "DS002"},
	{"opengrep", "dockerfile.security.missing-user.missing-user"},
	{"checkov", "CKV_DOCKER_8"},
	{"opengrep", "dockerfile.security.last-user-is-root.last-user-is-root"},
}

func TestConfigDockerfileUser(t *testing.T) {
	tests := []struct {
		name    string
		lines   []string
		verdict Verdict
	}{
		{name: "no user", lines: []string{"FROM alpine:3.20", "RUN echo hi"}, verdict: VerdictInconclusive},
		{name: "last user root", lines: []string{"FROM alpine:3.20", "USER app", "USER root"}, verdict: VerdictConfirmed},
		{name: "last user non-root", lines: []string{"FROM alpine:3.20", "USER root", "USER app"}, verdict: VerdictRefuted},
		{name: "last user variable inconclusive", lines: []string{"FROM alpine:3.20", "USER root", "USER $APP_USER"}, verdict: VerdictInconclusive},
		{name: "non root user", lines: []string{"FROM alpine:3.20", "RUN echo hi", "USER app"}, verdict: VerdictRefuted},
		{name: "user root", lines: []string{"FROM alpine:3.20", "USER root"}, verdict: VerdictConfirmed},
		{name: "user 0", lines: []string{"FROM alpine:3.20", "USER 0"}, verdict: VerdictConfirmed},
		{name: "user 0:0", lines: []string{"FROM alpine:3.20", "USER 0:0"}, verdict: VerdictConfirmed},
		{name: "lowercase instruction", lines: []string{"from alpine:3.20", "user nobody"}, verdict: VerdictRefuted},
		{name: "commented user ignored", lines: []string{"FROM alpine:3.20", "# USER app", "RUN echo hi"}, verdict: VerdictInconclusive},
		{name: "multistage final has no user", lines: []string{
			"FROM golang:1.23 AS build",
			"RUN go build -o /app",
			"FROM alpine:3.20",
			"COPY --from=build /app /app",
		}, verdict: VerdictInconclusive},
		{name: "multistage final has user", lines: []string{
			"FROM golang:1.23 AS build",
			"USER root",
			"RUN go build -o /app",
			"FROM alpine:3.20",
			"COPY --from=build /app /app",
			"USER 1000",
		}, verdict: VerdictRefuted},
		{name: "user before final from does not count", lines: []string{
			"FROM golang:1.23 AS build",
			"USER app",
			"FROM alpine:3.20",
			"RUN echo hi",
		}, verdict: VerdictInconclusive},
		{name: "arg variable user inconclusive", lines: []string{
			"FROM alpine:3.20",
			"ARG USERNAME=app",
			"USER ${USERNAME}",
		}, verdict: VerdictInconclusive},
		{name: "line continuation", lines: []string{
			"FROM alpine:3.20",
			"RUN apt-get update \\",
			"  && apt-get install -y curl",
			"USER app",
		}, verdict: VerdictRefuted},
		{name: "user with group non-root", lines: []string{"FROM alpine:3.20", "USER app:app"}, verdict: VerdictRefuted},
		{name: "user numeric non-root", lines: []string{"FROM alpine:3.20", "USER 1000:1000"}, verdict: VerdictRefuted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSource(t, dir, "Dockerfile", tt.lines...)
			for _, rule := range userRules {
				res, err := configOracle{}.Prove(context.Background(), dir, cfgFinding(rule.tool, rule.rule, "Dockerfile"))
				if err != nil {
					t.Fatalf("Prove: %v", err)
				}
				if res.Verdict != tt.verdict {
					t.Fatalf("rule %s verdict = %s want %s (evidence: %s)", rule.rule, res.Verdict, tt.verdict, res.Evidence)
				}
				if tt.verdict == VerdictConfirmed {
					if res.Reproducer == nil || res.Reproducer.Kind != "config" {
						t.Fatalf("rule %s missing config reproducer: %+v", rule.rule, res.Reproducer)
					}
				} else if res.Reproducer != nil {
					t.Fatalf("unexpected reproducer")
				}
			}
		})
	}
}

func TestConfigDockerfileHealthcheck(t *testing.T) {
	tests := []struct {
		name    string
		lines   []string
		verdict Verdict
	}{
		{name: "no healthcheck", lines: []string{"FROM alpine:3.20", "CMD [\"./app\"]"}, verdict: VerdictInconclusive},
		{name: "has healthcheck", lines: []string{"FROM alpine:3.20", "HEALTHCHECK CMD curl -f http://localhost/ || exit 1"}, verdict: VerdictRefuted},
		{name: "healthcheck none", lines: []string{"FROM alpine:3.20", "HEALTHCHECK NONE"}, verdict: VerdictConfirmed},
		{name: "last healthcheck none", lines: []string{"FROM alpine:3.20", "HEALTHCHECK CMD true", "HEALTHCHECK NONE"}, verdict: VerdictConfirmed},
		{name: "last healthcheck enabled", lines: []string{"FROM alpine:3.20", "HEALTHCHECK NONE", "HEALTHCHECK CMD true"}, verdict: VerdictRefuted},
		{name: "multistage only build has healthcheck", lines: []string{
			"FROM golang:1.23 AS build",
			"HEALTHCHECK CMD true",
			"FROM alpine:3.20",
			"CMD [\"./app\"]",
		}, verdict: VerdictInconclusive},
		{name: "multistage final has healthcheck", lines: []string{
			"FROM golang:1.23 AS build",
			"FROM alpine:3.20",
			"HEALTHCHECK --interval=30s CMD curl -f http://localhost/",
		}, verdict: VerdictRefuted},
		{name: "lowercase", lines: []string{"FROM alpine:3.20", "healthcheck cmd true"}, verdict: VerdictRefuted},
		{name: "line continuation", lines: []string{
			"FROM alpine:3.20",
			"HEALTHCHECK --interval=30s \\",
			"  CMD curl -f http://localhost/",
		}, verdict: VerdictRefuted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSource(t, dir, "Dockerfile", tt.lines...)
			for _, rule := range []struct{ tool, rule string }{
				{"checkov", "CKV_DOCKER_2"}, {"trivy", "DS026"},
			} {
				res, err := configOracle{}.Prove(context.Background(), dir, cfgFinding(rule.tool, rule.rule, "Dockerfile"))
				if err != nil {
					t.Fatal(err)
				}
				if res.Verdict != tt.verdict {
					t.Fatalf("rule %s verdict = %s want %s (evidence: %s)", rule.rule, res.Verdict, tt.verdict, res.Evidence)
				}
				if tt.verdict == VerdictConfirmed {
					if res.Reproducer == nil || res.Reproducer.Kind != "config" {
						t.Fatalf("rule %s missing config reproducer: %+v", rule.rule, res.Reproducer)
					}
				} else if res.Reproducer != nil {
					t.Fatalf("unexpected reproducer")
				}
			}
		})
	}
}

func TestConfigWorkflowPermissions(t *testing.T) {
	tests := []struct {
		name    string
		lines   []string
		verdict Verdict
	}{
		{name: "missing permissions", lines: []string{"name: ci", "on: push", "jobs:", "  test:", "    runs-on: ubuntu-latest"}, verdict: VerdictConfirmed},
		{name: "write-all", lines: []string{"name: ci", "on: push", "permissions: write-all", "jobs:"}, verdict: VerdictConfirmed},
		{name: "read-all", lines: []string{"name: ci", "on: push", "permissions: read-all", "jobs:"}, verdict: VerdictRefuted},
		{name: "scoped permissions", lines: []string{"name: ci", "on: push", "permissions:", "  contents: read", "jobs:"}, verdict: VerdictRefuted},
		{name: "empty permissions map", lines: []string{"name: ci", "permissions: {}", "jobs:"}, verdict: VerdictRefuted},
		{name: "all jobs scoped, no top-level", lines: []string{
			"name: ci", "on: push", "jobs:", "  test:", "    permissions:", "      contents: read",
		}, verdict: VerdictInconclusive},
		{name: "all jobs scoped, multiple jobs", lines: []string{
			"name: ci", "on: push", "jobs:",
			"  build:", "    permissions:", "      contents: read",
			"  deploy:", "    permissions:", "      contents: read",
		}, verdict: VerdictInconclusive},
		{name: "one job without permissions, no top-level", lines: []string{
			"name: ci", "on: push", "jobs:",
			"  build:", "    permissions:", "      contents: read",
			"  deploy:", "    runs-on: ubuntu-latest",
		}, verdict: VerdictConfirmed},
		{name: "nested workflow key not confused", lines: []string{
			"name: reusable",
			"on:",
			"  workflow_call:",
			"    inputs:",
			"      x:",
			"        type: string",
			"jobs:",
			"  test:",
			"    runs-on: ubuntu-latest",
		}, verdict: VerdictConfirmed},
		{name: "permissions after jobs only job-level", lines: []string{
			"name: ci", "on: push", "jobs:", "  test:", "    runs-on: ubuntu-latest", "    permissions:", "      contents: read",
		}, verdict: VerdictInconclusive},
		{name: "quoted write-all", lines: []string{"name: ci", "permissions: \"write-all\"", "jobs:"}, verdict: VerdictConfirmed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeSource(t, dir, ".github/workflows/ci.yml", tt.lines...)
			res, err := configOracle{}.Prove(context.Background(), dir, cfgFinding("checkov", "CKV2_GHA_1", ".github/workflows/ci.yml"))
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != tt.verdict {
				t.Fatalf("verdict = %s want %s (evidence: %s)", res.Verdict, tt.verdict, res.Evidence)
			}
			if tt.verdict == VerdictConfirmed {
				if res.Reproducer == nil || res.Reproducer.Kind != "config" {
					t.Fatalf("missing config reproducer: %+v", res.Reproducer)
				}
			} else if res.Reproducer != nil {
				t.Fatalf("unexpected reproducer")
			}
		})
	}
}

func TestConfigMissingFileRefuted(t *testing.T) {
	dir := t.TempDir()
	res, err := configOracle{}.Prove(context.Background(), dir, cfgFinding("checkov", "CKV_DOCKER_3", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictRefuted {
		t.Fatalf("verdict = %s want refuted (%s)", res.Verdict, res.Evidence)
	}
}

func TestConfigMissingFileRefutedEvenWhenOtherDockerfileVulnerable(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "Dockerfile.prod", "FROM alpine:3.20", "USER root")
	res, err := configOracle{}.Prove(context.Background(), dir, cfgFinding("checkov", "CKV_DOCKER_3", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictRefuted {
		t.Fatalf("verdict = %s want refuted (%s)", res.Verdict, res.Evidence)
	}
	if res.Reproducer != nil {
		t.Fatalf("unexpected reproducer: %+v", res.Reproducer)
	}
}

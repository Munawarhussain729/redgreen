package stage1

import (
	"strings"
	"time"
)

// toolSpec describes one stage-1 scanner: the image to run, the CLI
// args that make it emit SARIF into /out, and whether it genuinely
// needs network access.
type toolSpec struct {
	name    string
	image   string
	args    []string
	network bool     // see per-tool comments
	env     []string // extra container env on top of HOME=/tmp
	// rules mounts redgreen's own rules and configs read-only at /rules.
	// Their version joins the cache key, see rulesVersion.
	rules bool
	// neutralize lists inline suppression markers that no flag turns off.
	// Files holding one are replaced by a copy with the marker broken.
	neutralize []string
	// registry pins opengrep's registry ruleset on the host and mounts it
	// at registryMount, see registry.go. Its digest joins the cache key.
	registry bool
	// cacheMaxAge limits how long cached findings stay valid; advisory
	// tools need a fresh vulnerability database.
	cacheMaxAge time.Duration
	empty       string // error text that means there was nothing to scan
	// appliesTo reports whether the tree has anything this tool checks. A
	// nil appliesTo means the tool always runs.
	appliesTo func(root string) bool
}

// version approximates the tool version by the image tag; the image
// digest in the cache key catches tagless or mutable images anyway.
func (t toolSpec) version() string {
	ref := t.image
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[i+1:]
	}
	return "latest"
}

// The source tree is always mounted read-only at /src and a fresh
// scratch dir writable at /out. Scanners that exit non-zero on findings
// (gitleaks, osv-scanner) get a flag to keep exit 0; for the rest a
// failed run only counts as skipped when no report is produced.
var tools = []toolSpec{
	{
		name:  "gitleaks",
		image: "zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
		// secrets scan is fully offline; --redact keeps cleartext out of
		// the report we cache and forward. The config and
		// --ignore-gitleaks-allow keep the project's own allowlists and
		// inline gitleaks:allow comments from hiding a secret.
		rules: true,
		args: []string{
			"detect", "--source", "/src", "--no-git",
			"--config", "/rules/" + gitleaksFile, "--ignore-gitleaks-allow",
			"--report-format", "sarif", "--report-path", "/out/gitleaks.sarif",
			"--exit-code", "0", "--redact",
		},
	},
	{
		name:  "trivy",
		image: "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
		// needs network on the first run to pull the vulnerability DB;
		// the DB lands in a persistent cache mount so later runs stay
		// fast, and air-gapped runs can pre-seed that dir instead
		network: true,
		args: []string{
			"fs", "--scanners", "vuln,secret,misconfig",
			"--format", "sarif", "--output", "/out/trivy.sarif",
			"--cache-dir", "/cache", "/src",
		},
		env:         []string{"TRIVY_CACHE_DIR=/cache"},
		neutralize:  []string{"trivy:ignore", "tfsec:ignore"},
		cacheMaxAge: 24 * time.Hour,
	},
	{
		name:  "osv-scanner",
		image: "ghcr.io/google/osv-scanner:v2.8.1@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612",
		// queries the osv.dev API per dependency; no offline mode.
		// --config keeps a project's osv-scanner.toml from hiding packages.
		network: true,
		rules:   true,
		// it fails on a project with nothing for it to read
		empty:       "No package sources found",
		cacheMaxAge: 24 * time.Hour,
		args: []string{
			"scan", "--recursive", "--config", "/rules/" + osvFile,
			"--format", "sarif", "--output-file", "/out/osv.sarif", "/src",
		},
	},
	{
		name:  "checkov",
		image: "bridgecrew/checkov:3.4.20@sha256:1c5f618d66e66483f015ece1beded362239ab77ac9de6841a3c89c44b2dadfb3",
		// static IaC checks run offline; --soft-fail keeps a findings
		// run from looking like a crash. checkov treats the output path
		// as a directory and writes results_sarif.sarif inside it.
		// --config-file keeps a project's .checkov.yaml from skipping checks.
		rules:     true,
		appliesTo: hasInfrastructure,
		// checkov honours inline skips and reports the finding as a
		// warning instead of an error, so both annotation spellings are broken.
		neutralize: []string{"checkov:skip", "checkov.io/skip"},
		args: []string{
			"-d", "/src", "-o", "sarif",
			"--output-file-path", "/out", "--soft-fail",
			"--config-file", "/rules/" + checkovFile,
		},
	},
	{
		name: "opengrep",
		// opengrep ships release binaries only; no official image
		// exists. Built from docker/opengrep — checksum-pinned,
		// scratch runtime, amd64 and arm64.
		image: "ghcr.io/munawarhussain729/redgreen-opengrep:1.33.1@sha256:8766bf86acea520b50eb10ea29b50b97b5395974b4d5c99deb97a47183ff40de",
		// the registry ruleset ("--config auto") is pinned by redgreen
		// and mounted in, so the container needs no network. redgreen's
		// own rules come from the embedded file mounted at /rules.
		rules:    true,
		registry: true,
		args: []string{
			"scan", "--config", registryMount, "--config", "/rules/" + rulesFile,
			"--sarif", "--output", "/out/opengrep.sarif", "/src",
		},
	},
}

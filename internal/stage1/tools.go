package stage1

import "strings"

// toolSpec describes one stage-1 scanner: the image to run, the CLI
// args that make it emit SARIF into /out, and whether it genuinely
// needs network access.
type toolSpec struct {
	name    string
	image   string
	args    []string
	network bool     // see per-tool comments
	env     []string // extra container env on top of HOME=/tmp
	// rules mounts redgreen's own ruleset read-only at /rules. Its
	// version joins the cache key, see rulesVersion.
	rules bool
	empty string // error text that means there was nothing to scan
}

// version approximates the tool version by the image tag; the image
// digest in the cache key catches tagless or mutable images anyway.
func (t toolSpec) version() string {
	if i := strings.LastIndex(t.image, ":"); i > strings.LastIndex(t.image, "/") {
		return t.image[i+1:]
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
		image: "zricethezav/gitleaks:v8.18.4",
		// secrets scan is fully offline; --redact keeps cleartext out of
		// the report we cache and forward
		args: []string{
			"detect", "--source", "/src", "--no-git",
			"--report-format", "sarif", "--report-path", "/out/gitleaks.sarif",
			"--exit-code", "0", "--redact",
		},
	},
	{
		name:  "trivy",
		image: "aquasec/trivy:0.58.0",
		// needs network on the first run to pull the vulnerability DB;
		// the DB lands in a persistent cache mount so later runs stay
		// fast, and air-gapped runs can pre-seed that dir instead
		network: true,
		args: []string{
			"fs", "--scanners", "vuln,secret,config",
			"--format", "sarif", "--output", "/out/trivy.sarif",
			"--cache-dir", "/cache", "/src",
		},
		env: []string{"TRIVY_CACHE_DIR=/cache"},
	},
	{
		name:  "osv-scanner",
		image: "ghcr.io/google/osv-scanner:v2.0.2",
		// queries the osv.dev API per dependency; no offline mode
		network: true,
		// it fails on a project with nothing for it to read
		empty: "No package sources found",
		args: []string{
			"scan", "--recursive",
			"--format", "sarif", "--output", "/out/osv.sarif", "/src",
		},
	},
	{
		name:  "checkov",
		image: "bridgecrew/checkov:3.4.15",
		// static IaC checks run offline; --soft-fail keeps a findings
		// run from looking like a crash. checkov treats the output path
		// as a directory and writes results_sarif.sarif inside it
		args: []string{
			"-d", "/src", "-o", "sarif",
			"--output-file-path", "/out", "--soft-fail",
		},
	},
	{
		name: "opengrep",
		// opengrep ships release binaries only; no official image
		// exists. Built from docker/opengrep — checksum-pinned,
		// scratch runtime, amd64 and arm64.
		image: "ghcr.io/munawarhussain729/redgreen-opengrep:1.33.1",
		// --config auto downloads the registry ruleset at run time;
		// redgreen's own rules come from the embedded file mounted at /rules
		network: true,
		rules:   true,
		args: []string{
			"scan", "--config", "auto", "--config", "/rules/" + rulesFile,
			"--sarif", "--output", "/out/opengrep.sarif", "/src",
		},
	},
}

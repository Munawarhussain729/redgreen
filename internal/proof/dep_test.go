package proof

import (
	"context"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

func depFinding(tool, path, msg string) finding.Finding {
	return finding.Finding{
		ID:       "f-1",
		Tool:     tool,
		RuleID:   "CVE-2024-0001",
		Message:  msg,
		Location: finding.Location{Path: path, StartLine: 1},
	}
}

func TestDepSupports(t *testing.T) {
	o := depOracle{}
	cases := []struct {
		f    finding.Finding
		want bool
	}{
		{depFinding("trivy", "go.sum", ""), true},
		{depFinding("osv-scanner", "go.mod", ""), true},
		{depFinding("trivy", "package-lock.json", ""), true},
		{depFinding("trivy", "requirements.txt", ""), true},
		{depFinding("trivy", "Dockerfile", ""), false},
		{depFinding("checkov", "go.mod", ""), false},
		{depFinding("gitleaks", "go.sum", ""), false},
	}
	for i, c := range cases {
		if got := o.Supports(c.f); got != c.want {
			t.Errorf("case %d: Supports(%s %s) = %t, want %t", i, c.f.Tool, c.f.Location.Path, got, c.want)
		}
	}
}

func TestDepProve(t *testing.T) {
	gosum := []string{
		"golang.org/x/text v0.3.7 h1:abc=",
		"golang.org/x/text v0.3.7/go.mod h1:def=",
	}
	gomod := []string{
		"module example.com/app",
		"",
		"go 1.23",
		"",
		"require (",
		"\tgopkg.in/yaml.v3 v3.0.0",
		")",
	}
	pkglock := `{"packages": {"": {}, "node_modules/lodash": {"version": "4.17.20"}}}`
	reqs := []string{"requests==2.31.0", "flask==3.0.0"}

	tests := []struct {
		name           string
		path           string
		content        []string // joined with \n
		msg            string
		verdict        Verdict
		wantReproRange string
	}{
		{
			name: "below fixed version",
			path: "go.sum", content: gosum,
			msg:     "Package: golang.org/x/text\nInstalled Version: v0.3.7\nVulnerability CVE-2024-0001\nFixed Version: v0.3.8",
			verdict: VerdictConfirmed, wantReproRange: "0..0.3.7",
		},
		{
			name: "at fixed version",
			path: "go.sum", content: []string{"golang.org/x/text v0.3.8 h1:abc="},
			msg:     "Package: golang.org/x/text\nInstalled Version: v0.3.7\nFixed Version: v0.3.8",
			verdict: VerdictRefuted,
		},
		{
			name: "package gone",
			path: "go.sum", content: gosum,
			msg:     "Package: golang.org/x/sys\nInstalled Version: v0.1.0\nFixed Version: v0.1.1",
			verdict: VerdictRefuted,
		},
		{
			name: "same pinned version, no fix data",
			path: "go.mod", content: gomod,
			msg:     "Package: yaml.v3\nInstalled Version: v3.0.0\nVulnerability GHSA-xxxx-yyyy-zzzz",
			verdict: VerdictConfirmed, wantReproRange: "0..v3.0.0",
		},
		{
			name: "pin drifted, no fix data",
			path: "go.mod", content: gomod,
			msg:     "Package: yaml.v3\nInstalled Version: v2.4.0\nVulnerability GHSA-xxxx-yyyy-zzzz",
			verdict: VerdictInconclusive,
		},
		{
			name: "requirements pinned vulnerable",
			path: "requirements.txt", content: reqs,
			msg:     "Package: requests\nInstalled Version: 2.31.0\nFixed Version: 2.32.0",
			verdict: VerdictConfirmed, wantReproRange: "0..2.31.0",
		},
		{
			name: "package-lock below fixed",
			path: "package-lock.json", content: []string{pkglock},
			msg:     "Package: lodash\nInstalled Version: 4.17.20\nFixed Version: 4.17.21",
			verdict: VerdictConfirmed, wantReproRange: "0..4.17.20",
		},
		{
			name: "package-lock fixed",
			path: "package-lock.json", content: []string{`{"packages": {"node_modules/lodash": {"version": "4.17.21"}}}`},
			msg:     "Package: lodash\nInstalled Version: 4.17.20\nFixed Version: 4.17.21",
			verdict: VerdictRefuted,
		},
		{
			name: "manifest deleted",
			path: "go.sum", content: nil,
			msg:     "Package: golang.org/x/text\nInstalled Version: v0.3.7\nFixed Version: v0.3.8",
			verdict: VerdictRefuted,
		},
		{
			name: "no package in message",
			path: "go.sum", content: gosum,
			msg:     "Vulnerability found",
			verdict: VerdictInconclusive,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.content != nil {
				writeSource(t, dir, tt.path, tt.content...)
			}
			f := depFinding("trivy", tt.path, tt.msg)
			res, err := depOracle{}.Prove(context.Background(), dir, f)
			if err != nil {
				t.Fatalf("Prove: %v", err)
			}
			if res.Verdict != tt.verdict {
				t.Fatalf("verdict = %s, want %s (evidence: %s)", res.Verdict, tt.verdict, res.Evidence)
			}
			if tt.wantReproRange != "" {
				if res.Reproducer == nil {
					t.Fatal("expected reproducer")
				}
				if got := res.Reproducer.Files["range"]; got != tt.wantReproRange {
					t.Fatalf("range = %s, want %s", got, tt.wantReproRange)
				}
				if res.Reproducer.Kind != "dep-version" {
					t.Fatalf("kind = %s", res.Reproducer.Kind)
				}
			}
		})
	}
}

func TestDepFirstTokenPackage(t *testing.T) {
	// Scanner messages without labelled fields still name the package.
	m := parseDepMessage("yaml.v3 has a stack exhaustion vulnerability")
	if m.pkg != "yaml.v3" {
		t.Fatalf("pkg = %q", m.pkg)
	}
	m = parseDepMessage("openssl: denial of service via malformed certificate")
	if m.pkg != "openssl" {
		t.Fatalf("pkg = %q", m.pkg)
	}
}

func TestDepLockfileJudgesEveryCopy(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "package-lock.json", `{
  "name": "x",
  "lockfileVersion": 3,
  "packages": {
    "": {"version":"1.0.0"},
    "node_modules/a": {"version":"0.5.0"},
    "node_modules/b/node_modules/a": {"version":"2.0.0"}
  }
}`)
	f := depFinding("trivy", "package-lock.json",
		"Package: a\nInstalled Version: 1.0.0\nFixed Version: 2.0.0")
	res, err := depOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %s, want confirmed (evidence: %s)", res.Verdict, res.Evidence)
	}
}

func TestDepLockfileSameMajorFixedVersion(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "package-lock.json", `{
  "name": "x",
  "lockfileVersion": 3,
  "packages": {
    "": {"version":"1.0.0"},
    "node_modules/a": {"version":"2.0.0"},
    "node_modules/b/node_modules/a": {"version":"1.1.12"}
  }
}`)
	f := depFinding("trivy", "package-lock.json",
		"Package: a\nInstalled Version: 2.0.0\nFixed Version: 2.0.2")
	f.Properties = map[string]string{"fixedVersions": "1.1.12, 2.0.2"}
	res, err := depOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictConfirmed {
		t.Fatalf("verdict = %s, want confirmed (evidence: %s)", res.Verdict, res.Evidence)
	}

	// only the 1.1.12 copy remains; 1.1.12 is fixed for its major line.
	writeSource(t, dir, "package-lock.json", `{
  "name": "x",
  "lockfileVersion": 3,
  "packages": {
    "": {"version":"1.0.0"},
    "node_modules/a": {"version":"1.1.12"}
  }
}`)
	res, err = depOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictRefuted {
		t.Fatalf("verdict = %s, want refuted (evidence: %s)", res.Verdict, res.Evidence)
	}
}

func TestDepRequirementsNonExactPinInconclusive(t *testing.T) {
	for _, line := range []string{
		"requests>=1.0",
		"requests~=1.0",
		"requests[socks]==1.0",
		"requests==1.0 ; python_version>'3'",
		"Requests>=1.0",
	} {
		dir := t.TempDir()
		writeSource(t, dir, "requirements.txt", line)
		f := depFinding("trivy", "requirements.txt",
			"Package: requests\nInstalled Version: 1.0\nFixed Version: 2.0")
		res, err := depOracle{}.Prove(context.Background(), dir, f)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != VerdictInconclusive {
			t.Fatalf("%q: verdict = %s, want inconclusive (evidence: %s)", line, res.Verdict, res.Evidence)
		}
	}
}

func TestDepGoSumPrefersGoModVersion(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "go.mod", "module example.com/app", "", "go 1.23", "", "require github.com/acme/mod v2.0.0")
	writeSource(t, dir, "go.sum",
		"github.com/acme/mod v0.9.0 h1:old=",
		"github.com/acme/mod v0.9.0/go.mod h1:old=",
		"github.com/acme/mod v2.0.0 h1:new=",
		"github.com/acme/mod v2.0.0/go.mod h1:new=",
	)
	f := depFinding("trivy", "go.sum",
		"Package: github.com/acme/mod\nInstalled Version: v0.9.0\nFixed Version: v2.0.0")
	res, err := depOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictRefuted {
		t.Fatalf("verdict = %s, want refuted (evidence: %s)", res.Verdict, res.Evidence)
	}
}

func TestDepGoSumUsesHighestWhenNoGoMod(t *testing.T) {
	dir := t.TempDir()
	writeSource(t, dir, "go.sum",
		"github.com/acme/mod v0.9.0 h1:old=",
		"github.com/acme/mod v2.0.0 h1:new=",
	)
	f := depFinding("trivy", "go.sum",
		"Package: github.com/acme/mod\nInstalled Version: v0.9.0\nFixed Version: v2.0.0")
	res, err := depOracle{}.Prove(context.Background(), dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictRefuted {
		t.Fatalf("verdict = %s, want refuted (evidence: %s)", res.Verdict, res.Evidence)
	}
}

func TestParseVersion(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want []int
		ok   bool
	}{
		{"v1.2.3", []int{1, 2, 3}, true},
		{"0.3.7", []int{0, 3, 7}, true},
		{"1.0.2u", []int{1, 0, 2}, true},
		{"2", []int{2}, true},
		{"", nil, false},
		{"latest", nil, false},
	} {
		got, ok := parseVersion(tt.in)
		if ok != tt.ok {
			t.Fatalf("parseVersion(%q) ok = %t", tt.in, ok)
		}
		if !ok {
			continue
		}
		if len(got) != len(tt.want) {
			t.Fatalf("parseVersion(%q) = %v", tt.in, got)
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Fatalf("parseVersion(%q) = %v", tt.in, got)
			}
		}
	}
}

func TestCmpVersions(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"1.2.3", "1.2.4", -1},
		{"1.10.0", "1.9.9", 1},
		{"v0.3.7", "0.3.8", -1},
		{"1.2", "1.2.0", 0},
		{"1.0.2u", "1.0.2t", 1},
	} {
		if got := cmpVersionStrings(tt.a, tt.b); got != tt.want {
			t.Errorf("cmpVersionStrings(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestPrevVersion(t *testing.T) {
	for _, tt := range []struct {
		in, want string
		ok       bool
	}{
		{"v0.3.8", "0.3.7", true},
		{"1.2.4", "1.2.3", true},
		{"2.0.0", "", false},
		{"1.0.2u", "", false},
	} {
		got, ok := prevVersion(tt.in)
		if ok != tt.ok || got != tt.want {
			t.Errorf("prevVersion(%q) = %q,%t want %q,%t", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

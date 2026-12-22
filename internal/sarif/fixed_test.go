package sarif

import (
	"encoding/json"
	"testing"
)

func TestParseFixedVersions(t *testing.T) {
	help := "### Affected Packages\n\n| Source | Package Name | Package Version |\n| --- | --- | --- |\n| lockfile:/src/package-lock.json | ms | 2.0.0 |\n\n### Fixed Versions\n\n| Vulnerability ID | Package Name | Fixed Version |\n| --- | --- | --- |\n| GHSA-a | ms | 2.1.0 |\n| GHSA-a | other | 9.9.9 |\n| GHSA-a | ms | 1.0.1 |\n\nIf you believe"
	data := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"osv-scanner","rules":[{"id":"CVE-1","help":{"markdown":` +
		quote(t, help) + `}}]}},"results":[{"ruleId":"CVE-1","message":{"text":"Package 'ms@2.0.0' is vulnerable to 'CVE-1'."}}]}]}`
	got, err := Parse([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if v := got[0].Properties["fixedVersions"]; v != "2.1.0,1.0.1" {
		t.Fatalf("fixedVersions = %q", v)
	}
}

func quote(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

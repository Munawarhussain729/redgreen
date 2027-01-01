package proof

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// With no known fix, another version is not proof of a fix.
func TestLockfileOtherVersionWithoutFixIsInconclusive(t *testing.T) {
	for file, content := range map[string]string{
		"pnpm-lock.yaml":    "packages:\n\n  a@4.17.21:\n    resolution: {x}\n",
		"package-lock.json": `{"packages":{"node_modules/a":{"version":"4.17.21"}}}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := depOracle{}.Prove(context.Background(), dir, finding.Finding{ID: "f", Tool: "trivy",
			Message: "Package: a\nInstalled Version: 4.17.20\n", Location: finding.Location{Path: file}})
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != VerdictInconclusive {
			t.Errorf("%s: %s (%s)", file, res.Verdict, res.Evidence)
		}
	}
}

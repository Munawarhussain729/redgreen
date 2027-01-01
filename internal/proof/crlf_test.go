package proof

import (
	"slices"
	"testing"
)

func TestLockVersionsWithCRLF(t *testing.T) {
	pnpm := "lockfileVersion: '9.0'\r\n\r\npackages:\r\n\r\n  lodash@4.17.20:\r\n    resolution: {}\r\n"
	yarn := "# yarn lockfile v1\r\n\r\nlodash@^4.17.0:\r\n  version \"4.17.20\"\r\n"
	for name, got := range map[string][]string{
		"pnpm": pnpmLockVersions([]byte(pnpm), "lodash"),
		"yarn": yarnLockVersions([]byte(yarn), "lodash"),
	} {
		if !slices.Equal(got, []string{"4.17.20"}) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

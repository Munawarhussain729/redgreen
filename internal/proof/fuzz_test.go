package proof

import "testing"

func FuzzManifestVersion(f *testing.F) {
	f.Add([]byte(`{"dependencies":{"lodash":"4.17.20"}}`), "package.json", "lodash")
	f.Add([]byte(`{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`), "package-lock.json", "lodash")
	f.Add([]byte("require github.com/x/y v1.2.3\nreplace github.com/x/y => ../y\n"), "go.mod", "github.com/x/y")
	f.Add([]byte("github.com/x/y v1.2.3 h1:abc=\n"), "go.sum", "github.com/x/y")
	f.Add([]byte("requests==2.19.0\n"), "requirements.txt", "requests")
	f.Add([]byte(`{"default":{"requests":{"version":"2.19.0"}}}`), "Pipfile.lock", "requests")
	f.Add([]byte(`{"packages":[{"name":"guzzlehttp/guzzle","version":"7.4.0"}]}`), "composer.lock", "guzzlehttp/guzzle")
	f.Fuzz(func(t *testing.T, data []byte, base, pkg string) {
		_, _, _ = manifestVersion(data, base, pkg)
	})
}

func FuzzParseDepMessage(f *testing.F) {
	f.Add("Package: lodash\nInstalled Version: 4.17.20\nFixed Version: 4.17.21")
	f.Add("Package 'lodash@4.17.20' is vulnerable. Fixed in: 4.17.21, 4.17.22")
	f.Fuzz(func(t *testing.T, msg string) {
		_ = parseDepMessage(msg)
	})
}

func FuzzParseFixedVersions(f *testing.F) {
	f.Add("4.17.21, 4.17.22")
	f.Add(">=1.2.3 <1.2.9 || 2.0.0")
	f.Fuzz(func(t *testing.T, list string) {
		_ = parseFixedVersions(list)
	})
}

func FuzzParseDockerfile(f *testing.F) {
	f.Add("FROM node:22\nUSER root\nHEALTHCHECK CMD true\n")
	f.Add("FROM a \\\n  AS b\nUSER\tnode\n")
	f.Fuzz(func(t *testing.T, s string) {
		_ = parseDockerfile(s)
	})
}

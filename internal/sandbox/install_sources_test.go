package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// countDocker counts the install containers it is asked to start.
type countDocker struct{ calls int }

func (c *countDocker) Output(_ context.Context, args []string) ([]byte, error) {
	if len(args) > 0 && args[0] == "run" {
		c.calls++
	}
	return nil, nil
}

func writeProject(t *testing.T, pkg, lock string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(pkg), 0o644); err != nil {
		t.Fatal(err)
	}
	if lock != "" {
		if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(lock), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const expressPkg = `{"dependencies":{"express":"4.19.2"%s}}`

func TestInstallRejectsNonRegistryDependencyURLs(t *testing.T) {
	for _, dep := range []string{
		`"evil": "http://10.0.0.5/evil.tgz"`,
		`"meta": "http://169.254.169.254/latest/meta-data/x.tgz"`,
		`"repo": "git+ssh://git@example.invalid/x.git"`,
		`"gh": "github:example/x"`,
		`"lookalike": "https://registry.npmjs.org.example.invalid/x.tgz"`,
	} {
		dir := writeProject(t, strings.Replace(expressPkg, "%s", ","+dep, 1), "")
		d := &countDocker{}
		if err := Install(context.Background(), dir, d); err == nil {
			t.Errorf("Install accepted %s", dep)
		}
		if d.calls != 0 {
			t.Errorf("docker ran for %s", dep)
		}
	}
}

func TestInstallRejectsNonRegistryLockfileURL(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.0.0","resolved":"http://10.0.0.5/x-1.0.0.tgz"}}}`
	dir := writeProject(t, strings.Replace(expressPkg, "%s", "", 1), lock)
	d := &countDocker{}
	if err := Install(context.Background(), dir, d); err == nil {
		t.Fatal("Install accepted a private resolved URL")
	}
	if d.calls != 0 {
		t.Fatal("docker ran for a rejected lockfile")
	}
}

func TestInstallAcceptsPublicRegistryOnly(t *testing.T) {
	lock := `{"lockfileVersion":3,"packages":{"":{"dependencies":{"express":"4.19.2"}},` +
		`"node_modules/express":{"version":"4.19.2","resolved":"https://registry.npmjs.org/express/-/express-4.19.2.tgz"},` +
		`"node_modules/x":{"version":"npm:y@1.0.0","resolved":"https://registry.npmjs.org/y/-/y-1.0.0.tgz"}}}`
	dir := writeProject(t, strings.Replace(expressPkg, "%s", `,"alias":"npm:y@1.0.0","range":"^1.2.3"`, 1), lock)
	d := &countDocker{}
	if err := Install(context.Background(), dir, d); err != nil {
		t.Fatalf("Install rejected public registry packages: %v", err)
	}
	if d.calls != 1 {
		t.Fatalf("docker calls = %d, want 1", d.calls)
	}
}

func TestInstallOptOutAllowsURLDependencies(t *testing.T) {
	dir := writeProject(t, strings.Replace(expressPkg, "%s", `,"evil":"http://10.0.0.5/evil.tgz"`, 1), "")
	d := &countDocker{}
	if err := InstallWithOptions(context.Background(), dir, d, InstallOptions{AllowURLDependencies: true}); err != nil {
		t.Fatalf("opt-out still rejected: %v", err)
	}
	if d.calls != 1 {
		t.Fatalf("docker calls = %d, want 1", d.calls)
	}
}

func TestInstallPinsNpmRegistry(t *testing.T) {
	args := installRunArgs("redgreen-sbx-install", "/tmp/stage", "501:20", publicRegistry, []string{"sh", "-c", "npm ci"})
	if !hasArg(args, "npm_config_registry=https://registry.npmjs.org/") {
		t.Fatalf("install does not pin the public registry: %v", args)
	}
}

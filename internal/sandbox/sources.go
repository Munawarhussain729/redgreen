package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/scrub"
)

// publicRegistry is the only registry install fetches packages from.
const publicRegistry = "https://registry.npmjs.org/"

// InstallOptions relaxes the checks that Install makes on a project.
type InstallOptions struct {
	// AllowURLDependencies keeps the project's npm configuration and accepts
	// dependencies that name a URL, a git address or a private registry.
	AllowURLDependencies bool
}

var (
	// rangeSpec is a semver range or dist-tag: no URL, path or host.
	rangeSpec = regexp.MustCompile(`^[A-Za-z0-9.^~<>=*|+ -]*$`)
	// aliasSpec is npm:name@range, with the name and range held to the same rules.
	aliasSpec = regexp.MustCompile(`^npm:(@[^/@:\s]+/)?[^/@:\s]+(@[A-Za-z0-9.^~<>=*|+ -]*)?$`)
	// specKeys hold dependency specs or resolved URLs in package.json and the lockfiles.
	specKeys = map[string]bool{
		"dependencies": true, "devDependencies": true, "optionalDependencies": true,
		"peerDependencies": true, "overrides": true, "resolutions": true,
		"requires": true, "resolved": true, "version": true,
	}
)

// checkSources rejects a project whose manifests or lockfiles would make npm
// fetch from anywhere but the public npm registry. It does not follow
// redirects.
func checkSources(dir string, pkg []byte) error {
	var manifest any
	if err := json.Unmarshal(pkg, &manifest); err != nil {
		return fmt.Errorf("parse package.json: %w", err)
	}
	if bad, ok := findForeignSpec(manifest, false); ok {
		return foreignSourceError("package.json", bad)
	}
	for _, name := range []string{"package-lock.json", "npm-shrinkwrap.json"} {
		if err := checkSourceFile(dir, name); err != nil {
			return err
		}
	}
	// npm also reads the manifests of workspaces and local dependencies.
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".redgreen", "node_modules":
				if p != dir {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if d.Name() != "package.json" || !d.Type().IsRegular() || p == filepath.Join(dir, "package.json") {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		return checkSourceFile(dir, rel)
	})
}

// checkSourceFile checks one manifest or lockfile, if it is there.
func checkSourceFile(dir, name string) error {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	if bad, ok := findForeignSpec(doc, false); ok {
		return foreignSourceError(name, bad)
	}
	return nil
}

// findForeignSpec returns the first spec under a specKeys entry that is not
// an allowed source.
func findForeignSpec(v any, inSpec bool) (string, bool) {
	switch t := v.(type) {
	case string:
		if inSpec && !allowedSpec(t) {
			return t, true
		}
	case map[string]any:
		for k, child := range t {
			if s, ok := findForeignSpec(child, inSpec || specKeys[k]); ok {
				return s, true
			}
		}
	case []any:
		for _, child := range t {
			if s, ok := findForeignSpec(child, inSpec); ok {
				return s, true
			}
		}
	}
	return "", false
}

// allowedSpec accepts a registry URL, a semver range or tag, an npm alias,
// and a local file, link or workspace reference.
func allowedSpec(s string) bool {
	switch {
	case strings.HasPrefix(s, publicRegistry):
		return true
	case strings.Contains(s, "://") || strings.Contains(s, "//"):
		return false
	case strings.HasPrefix(s, "file:"), strings.HasPrefix(s, "link:"), strings.HasPrefix(s, "workspace:"):
		return true
	case strings.HasPrefix(s, "npm:"):
		return aliasSpec.MatchString(s)
	}
	return rangeSpec.MatchString(s)
}

func foreignSourceError(file, spec string) error {
	return fmt.Errorf("%s names a source outside the public npm registry: %s; pass --allow-url-dependencies to install it anyway",
		file, scrub.Snippet(spec))
}

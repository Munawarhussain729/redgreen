package proof

import (
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// MultiCopyLockfile reports whether base is a lockfile that can pin several
// copies of one package, each of which must be judged on its own.
func MultiCopyLockfile(base string) bool {
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "Cargo.lock":
		return true
	}
	return false
}

// lockfileCopies lists every pinned copy of pkg in a MultiCopyLockfile.
func lockfileCopies(base string, data []byte, pkg string) []string {
	var out []string
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json":
		out = packageLockVersions(data, pkg)
	case "pnpm-lock.yaml":
		out = pnpmLockVersions(data, pkg)
	case "yarn.lock":
		out = yarnLockVersions(data, pkg)
	case "poetry.lock", "uv.lock", "Cargo.lock":
		out = tomlLockVersions(data, pkg)
	}
	slices.SortFunc(out, cmpVersionStrings)
	return out
}

// splitSpec splits "name@version" at the first @ after the first character,
// so a scoped name keeps its leading @. It returns empty strings when there
// is no such @.
func splitSpec(s string) (string, string) {
	if len(s) < 2 {
		return "", ""
	}
	i := strings.Index(s[1:], "@")
	if i < 0 {
		return "", ""
	}
	return s[:i+1], s[i+2:]
}

// pnpmLockVersions reads the copies from the packages and snapshots sections
// of a pnpm lockfile (v6 and v9 key layouts). A key is "name@version", with
// an optional leading slash and a peer suffix in parentheses.
func pnpmLockVersions(data []byte, pkg string) []string {
	var out []string
	section := ""
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] != ' ' {
			section = strings.TrimSuffix(strings.TrimSpace(line), ":")
			continue
		}
		if (section != "packages" && section != "snapshots") || !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") || !strings.HasSuffix(line, ":") {
			continue
		}
		key := strings.Trim(strings.TrimSuffix(strings.TrimSpace(line), ":"), `'"`)
		key = strings.TrimPrefix(key, "/")
		if i := strings.Index(key, "("); i >= 0 {
			key = key[:i]
		}
		if name, v := splitSpec(key); name == pkg && v != "" {
			out = append(out, v)
		}
	}
	return out
}

// yarnLockVersions reads the copies from a yarn lockfile, classic (v1) or
// berry. A header at column 0 lists specifiers such as "pkg@^1.0.0" or
// "pkg@npm:^1.0.0"; the version is the first indented version line after it.
func yarnLockVersions(data []byte, pkg string) []string {
	var out []string
	hit := false
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] != ' ' {
			hit = false
			for _, spec := range strings.Split(strings.TrimSuffix(strings.TrimSpace(line), ":"), ",") {
				if name, _ := splitSpec(strings.Trim(strings.TrimSpace(spec), `"`)); name == pkg {
					hit = true
				}
			}
			continue
		}
		if !hit || !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}
		rest := strings.TrimPrefix(line, "  version")
		if rest == line || !(strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, ":")) {
			continue
		}
		hit = false
		if v := strings.Trim(strings.TrimPrefix(rest, ":"), ` "`); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// tomlLockVersions reads the copies from poetry.lock, uv.lock and Cargo.lock:
// each [[package]] table gives a name and a version at its top level. Other
// tables, such as [package.dependencies], end the block.
func tomlLockVersions(data []byte, pkg string) []string {
	want := normalizePkgName(pkg)
	var out []string
	inPkg := false
	name, version := "", ""
	flush := func() {
		if inPkg && name != "" && version != "" && normalizePkgName(name) == want {
			out = append(out, version)
		}
		name, version = "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case line == "[[package]]":
			flush()
			inPkg = true
		case strings.HasPrefix(line, "["):
			flush()
			inPkg = false
		case inPkg && strings.HasPrefix(line, "name"):
			name = tomlString(line, "name", name)
		case inPkg && strings.HasPrefix(line, "version"):
			version = tomlString(line, "version", version)
		}
	}
	flush()
	return out
}

// tomlString returns the quoted value of a key = "value" line, or keep when
// the line is another key or the value is not a quoted string.
func tomlString(line, key, keep string) string {
	k, v, ok := strings.Cut(line, "=")
	if !ok || strings.TrimSpace(k) != key {
		return keep
	}
	v = strings.TrimSpace(v)
	if len(v) < 2 || v[0] != '"' {
		return keep
	}
	end := strings.IndexByte(v[1:], '"')
	if end < 0 {
		return keep
	}
	return v[1 : end+1]
}

// depFileNames are dependency files scanners report on that no reader here
// parses; lockfiles are caught by their .lock suffix.
var depFileNames = map[string]bool{
	"Pipfile":            true,
	"pyproject.toml":     true,
	"Cargo.toml":         true,
	"Gemfile":            true,
	"composer.json":      true,
	"pom.xml":            true,
	"build.gradle":       true,
	"build.gradle.kts":   true,
	"packages.lock.json": true,
	"Package.resolved":   true,
}

// UncheckedManifest reports whether f is a dependency finding in a manifest
// that the dependency oracle cannot read, so nothing checks its pins.
func UncheckedManifest(f finding.Finding) bool {
	if f.Tool != "trivy" && f.Tool != "osv-scanner" || (depOracle{}).Supports(f) {
		return false
	}
	base := path.Base(filepath.ToSlash(f.Location.Path))
	return depFileNames[base] || strings.HasSuffix(base, ".lock")
}

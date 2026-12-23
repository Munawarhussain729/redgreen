package proof

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
)

// depOracle re-checks trivy and osv-scanner findings without any advisory
// database: the finding's own message names the package and (usually) the
// installed and fixed versions, and the oracle re-reads the lockfile or
// manifest to see which version is pinned there now.
type depOracle struct{}

func (depOracle) Name() string { return "dependency" }

// depManifests are the filenames the oracle can parse a pinned version
// out of.
var depManifests = map[string]bool{
	"go.sum":            true,
	"go.mod":            true,
	"requirements.txt":  true,
	"Pipfile.lock":      true,
	"package.json":      true,
	"package-lock.json": true,
}

func (depOracle) Supports(f finding.Finding) bool {
	if f.Tool != "trivy" && f.Tool != "osv-scanner" {
		return false
	}
	return depManifests[filepath.Base(f.Location.Path)]
}

// Fields trivy writes into result messages; the fallback when they are
// absent is the message's first token, which scanner authors habitually
// make the package name ("openssl: denial of service ...").
var (
	depPackageRe   = regexp.MustCompile(`(?m)^\s*Package:\s*(\S+)`)
	depInstalledRe = regexp.MustCompile(`(?m)^\s*Installed Version:\s*(\S+)`)
	depFixedRe     = regexp.MustCompile(`(?m)^\s*Fixed Version:[ \t]*(\S.*)$`)
	depOSVRe       = regexp.MustCompile(`^Package '(.+)@([^@']+)' is vulnerable`)
	depVersionish  = regexp.MustCompile(`^v?[0-9]+[0-9A-Za-z.\-+]*$`)
)

// depMessage is the version metadata extracted from a finding's message.
type depMessage struct {
	pkg       string
	installed string
	fixed     string
}

func parseDepMessage(msg string) depMessage {
	var m depMessage
	if s := depOSVRe.FindStringSubmatch(msg); s != nil {
		return depMessage{pkg: s[1], installed: s[2]}
	}
	if s := depPackageRe.FindStringSubmatch(msg); s != nil {
		m.pkg = s[1]
	}
	if s := depInstalledRe.FindStringSubmatch(msg); s != nil {
		m.installed = s[1]
	}
	if s := depFixedRe.FindStringSubmatch(msg); s != nil {
		m.fixed = strings.TrimRight(s[1], ",")
	}
	if m.pkg == "" {
		// "openssl: denial of service ..." / "yaml.v3 has a ...": the
		// first token names the package when it looks like one — a
		// colon-terminated name, or one carrying a dot or slash.
		if fields := strings.Fields(msg); len(fields) > 0 {
			raw := fields[0]
			tok := strings.TrimRight(raw, ":,;\"'")
			if strings.ContainsAny(tok, "./") || strings.HasSuffix(raw, ":") {
				m.pkg = tok
			}
		}
	}
	return m
}

func (o depOracle) Prove(ctx context.Context, dir string, f finding.Finding) (Result, error) {
	res := Result{FindingID: f.ID, Oracle: o.Name()}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	path := findLocation(dir, f.Location.Path)
	data, err := readFile(dir, path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("%s no longer exists", path)
		return res, nil
	case err != nil:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("cannot read %s: %v", path, err)
		return res, nil
	}

	meta := parseDepMessage(f.Message)
	if meta.pkg == "" {
		res.Verdict = VerdictInconclusive
		res.Evidence = "the finding names no package"
		return res, nil
	}
	// there is one fix per release line: osv-scanner lists them in a
	// property, trivy in the message
	list := f.Properties["fixedVersions"]
	if list == "" {
		list = meta.fixed
	}
	fixes := parseFixedVersions(list)
	meta.fixed = installedFix(meta.installed, fixes)
	if meta.fixed != "" && !slices.Contains(fixes, meta.fixed) {
		fixes = append(fixes, meta.fixed)
	}
	base := filepath.Base(f.Location.Path)
	if base == "package-lock.json" {
		versions := packageLockVersions(data, meta.pkg)
		if len(versions) == 0 {
			res.Verdict = VerdictRefuted
			res.Evidence = fmt.Sprintf("%s no longer pins %s", path, meta.pkg)
			return res, nil
		}
		judged, ok := judgePackageLockCopies(versions, meta, fixes)
		if !ok {
			res.Verdict = VerdictInconclusive
			res.Evidence = fmt.Sprintf("%s pins %s but no comparable version was found", path, meta.pkg)
			return res, nil
		}
		if judged.vulnerable {
			res.Verdict = VerdictConfirmed
			res.Evidence = fmt.Sprintf("%s still pins %s at %s, below fixed %s",
				path, meta.pkg, judged.version, judged.fixed)
			res.Reproducer = depReproducer(path, meta.pkg, judged.version, judged.fixed, fixes)
			return res, nil
		}
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("%s pins %s but all copies are at or above their fixed versions", path, meta.pkg)
		return res, nil
	}

	pinned, found, present := manifestVersion(data, base, meta.pkg)
	if base == "go.sum" {
		if modData, err := readFile(dir, filepath.Join(filepath.Dir(path), "go.mod")); err == nil {
			if v, ok := linePinnedVersion(strings.Split(string(modData), "\n"), meta.pkg); ok {
				pinned, found, present = v, true, true
			}
		}
	}
	if !found {
		if present {
			res.Verdict = VerdictInconclusive
			res.Evidence = fmt.Sprintf("%s mentions %s but does not pin an exact comparable version", path, meta.pkg)
			return res, nil
		}
		res.Verdict = VerdictRefuted
		res.Evidence = fmt.Sprintf("%s no longer pins %s", path, meta.pkg)
		return res, nil
	}

	if meta.fixed != "" {
		if _, okP := parseVersion(pinned); !okP {
			res.Verdict = VerdictInconclusive
			res.Evidence = fmt.Sprintf("%s pins %s at %q; not a comparable version",
				path, meta.pkg, pinned)
			return res, nil
		}
		if _, okF := parseVersion(meta.fixed); !okF {
			res.Verdict = VerdictInconclusive
			res.Evidence = fmt.Sprintf("fixed version %q is not comparable", meta.fixed)
			return res, nil
		}
		if cmpVersionStrings(pinned, meta.fixed) >= 0 {
			res.Verdict = VerdictRefuted
			res.Evidence = fmt.Sprintf("%s pins %s at %s, at or above fixed %s",
				path, meta.pkg, pinned, meta.fixed)
			return res, nil
		}
		res.Verdict = VerdictConfirmed
		res.Evidence = fmt.Sprintf("%s still pins %s at %s, below fixed %s",
			path, meta.pkg, pinned, meta.fixed)
		res.Reproducer = depReproducer(path, meta.pkg, pinned, meta.fixed, fixes)
		return res, nil
	}

	switch {
	case meta.installed == "":
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s pins %s at %s but the finding records no version to check",
			path, meta.pkg, pinned)
	case sameVersion(pinned, meta.installed):
		res.Verdict = VerdictConfirmed
		res.Evidence = fmt.Sprintf("%s still pins %s at %s, the flagged version",
			path, meta.pkg, pinned)
		res.Reproducer = depReproducer(path, meta.pkg, pinned, "", fixes)
	default:
		res.Verdict = VerdictInconclusive
		res.Evidence = fmt.Sprintf("%s now pins %s at %s, not the flagged %s; no fixed version to check against",
			path, meta.pkg, pinned, meta.installed)
	}
	return res, nil
}

// installedFix picks the fix that applies to the installed version: the
// one on its own release line, else the next one up, else the highest.
func installedFix(installed string, fixes []string) string {
	if len(fixes) == 0 {
		return ""
	}
	fallback := nextFixed(strings.Join(fixes, ","), installed)
	if fallback == "" {
		fallback = fixes[len(fixes)-1]
	}
	return fixedForVersion(installed, fallback, fixes)
}

// nextFixed picks, from the fixed versions of every release line, the one
// that fixes the installed version: the lowest above it.
func nextFixed(list, installed string) string {
	best := ""
	for _, v := range parseFixedVersions(list) {
		if cmpVersionStrings(v, installed) <= 0 {
			continue
		}
		if best == "" || cmpVersionStrings(v, best) < 0 {
			best = v
		}
	}
	return best
}

func parseFixedVersions(list string) []string {
	out := []string{}
	for _, v := range strings.Split(list, ",") {
		v = strings.TrimSpace(strings.TrimRight(v, ","))
		if v == "" {
			continue
		}
		if _, ok := parseVersion(v); !ok {
			continue
		}
		out = append(out, v)
	}
	slices.SortFunc(out, cmpVersionStrings)
	return out
}

type lockCopyVerdict struct {
	version    string
	fixed      string
	vulnerable bool
}

func judgePackageLockCopies(versions []string, meta depMessage, fixedVersions []string) (lockCopyVerdict, bool) {
	judged := false
	var firstVuln *lockCopyVerdict
	for _, v := range versions {
		vv, ok := parseVersion(v)
		if !ok {
			continue
		}
		judged = true
		fixed := fixedForVersion(v, meta.fixed, fixedVersions)
		if fixed == "" {
			if meta.installed != "" && sameVersion(v, meta.installed) {
				c := lockCopyVerdict{version: v, vulnerable: true}
				if firstVuln == nil {
					firstVuln = &c
				}
				if meta.installed != "" && sameVersion(v, meta.installed) {
					return c, true
				}
			}
			continue
		}
		if _, ok := parseVersion(fixed); !ok {
			continue
		}
		if lockCopyVulnerable(vv, v, fixed, fixedVersions) {
			c := lockCopyVerdict{version: v, fixed: fixed, vulnerable: true}
			if meta.installed != "" && sameVersion(v, meta.installed) {
				return c, true
			}
			if firstVuln == nil {
				copy := c
				firstVuln = &copy
			}
		}
	}
	if !judged {
		return lockCopyVerdict{}, false
	}
	if firstVuln != nil {
		return *firstVuln, true
	}
	// report highest version for refuted evidence
	return lockCopyVerdict{version: versions[len(versions)-1], fixed: meta.fixed, vulnerable: false}, true
}

func lockCopyVulnerable(vv []int, v, fixed string, fixedVersions []string) bool {
	if fixed == "" {
		return false
	}
	if cmpVersionStrings(v, fixed) >= 0 {
		return false
	}
	// A copy is not vulnerable when a fixed version exists for the same
	// release line and the copy is at/above that fix.
	if len(vv) == 0 {
		return cmpVersionStrings(v, fixed) < 0
	}
	for _, fv := range fixedVersions {
		pv, ok := parseVersion(fv)
		if !ok || !sameReleaseLine(vv, pv) {
			continue
		}
		if cmpVersionStrings(v, fv) >= 0 {
			return false
		}
	}
	return cmpVersionStrings(v, fixed) < 0
}

func sameReleaseLine(v, f []int) bool {
	if len(v) == 0 || len(f) == 0 {
		return false
	}
	if v[0] != f[0] {
		return false
	}
	// When both versions carry a minor component, treat major.minor as the
	// release line (so 1.9.x and 1.14.x are distinct lines).
	if len(v) > 1 && len(f) > 1 {
		return v[1] == f[1]
	}
	return true
}

func fixedForVersion(v, fallback string, fixedVersions []string) string {
	vv, ok := parseVersion(v)
	if !ok || len(vv) == 0 {
		return fallback
	}
	bestAbove := ""
	bestAtOrBelow := ""
	for _, fv := range fixedVersions {
		pv, ok := parseVersion(fv)
		if !ok || !sameReleaseLine(vv, pv) {
			continue
		}
		if cmpVersionStrings(fv, v) > 0 {
			if bestAbove == "" || cmpVersionStrings(fv, bestAbove) < 0 {
				bestAbove = fv
			}
		} else if bestAtOrBelow == "" || cmpVersionStrings(fv, bestAtOrBelow) > 0 {
			bestAtOrBelow = fv
		}
	}
	if bestAbove != "" {
		return bestAbove
	}
	if bestAtOrBelow != "" {
		return bestAtOrBelow
	}
	return fallback
}

// packageLockVersions lists every copy of pkg in the lockfile, nested
// ones included.
func packageLockVersions(data []byte, pkg string) []string {
	var doc struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	var out []string
	if err := json.Unmarshal(data, &doc); err == nil {
		for key, e := range doc.Packages {
			if e.Version != "" && (key == "node_modules/"+pkg || strings.HasSuffix(key, "/node_modules/"+pkg)) {
				out = append(out, e.Version)
			}
		}
	}
	if len(out) == 0 {
		if v, ok := packageLockVersion(data, pkg); ok {
			out = []string{v}
		}
	}
	slices.SortFunc(out, cmpVersionStrings)
	return out
}

// depReproducer records the recipe the lock stage turns into a version
// check: the lockfile, the package, and the affected range as lo..hi.
// hi is the last vulnerable version when no fixed bound is available;
// when a fixed version is known the reproducer carries it so the test
// can stay red for every version below that fix.
func depReproducer(path, pkg, pinned, fixed string, fixedVersions []string) *Reproducer {
	lo := "0"
	hi := pinned
	// A lockfile can hold several release lines of one package, each with
	// its own fix, so a downgrade must stay red: start at 0 and rely on the
	// fixed-version rule (including same-major fixed lines).
	lockfile := filepath.Base(path) == "package-lock.json"
	if lockfile {
		lo = "0"
	} else if fixed != "" {
		if prev, ok := prevVersion(fixed); ok && cmpVersionStrings(prev, pinned) >= 0 {
			hi = prev
		}
	}
	if _, ok := parseVersion(hi); !ok {
		return nil
	}
	files := map[string]string{"path": path, "package": pkg, "range": lo + ".." + hi}
	if fixed != "" {
		if _, ok := parseVersion(fixed); ok {
			files["fixed"] = fixed
		}
	}
	if lockfile && len(fixedVersions) > 0 {
		files["fixedVersions"] = strings.Join(parseFixedVersions(strings.Join(fixedVersions, ",")), ",")
	}
	return &Reproducer{
		Kind:    "dep-version",
		Command: []string{"grep", "-nF", pkg, path},
		Files:   files,
		Expect:  fmt.Sprintf("%s is still pinned in %s at a version within %s..%s", pkg, path, lo, hi),
	}
}

// pinnedVersion reads the package's pinned version out of a manifest or
// lockfile. The parser is chosen by filename because each ecosystem's
// format differs.
func pinnedVersion(data []byte, base, pkg string) (string, bool) {
	v, found, _ := manifestVersion(data, base, pkg)
	return v, found
}

func manifestVersion(data []byte, base, pkg string) (string, bool, bool) {
	switch base {
	case "go.mod":
		v, ok := linePinnedVersion(strings.Split(string(data), "\n"), pkg)
		return v, ok, ok
	case "go.sum":
		v, ok := goSumVersion(data, pkg)
		return v, ok, ok
	case "requirements.txt":
		return requirementsVersion(strings.Split(string(data), "\n"), pkg)
	case "package.json":
		v, ok := packageJSONVersion(data, pkg)
		return v, ok, ok
	case "package-lock.json":
		v, ok := packageLockVersion(data, pkg)
		return v, ok, ok
	case "Pipfile.lock":
		v, ok := pipfileVersion(data, pkg)
		return v, ok, ok
	}
	return "", false, false
}

// linePinnedVersion scans field-separated manifest lines (go.sum and
// go.mod share the "module version" token order) for the package, then
// returns the first version-shaped field after it.
func linePinnedVersion(lines []string, pkg string) (string, bool) {
	for _, ln := range lines {
		fields := strings.Fields(ln)
		for i, field := range fields {
			if field != pkg && !strings.HasSuffix(field, "/"+pkg) {
				continue
			}
			for _, rest := range fields[i+1:] {
				v := strings.TrimSuffix(rest, "/go.mod")
				if depVersionish.MatchString(v) {
					return v, true
				}
			}
		}
	}
	return "", false
}

func goSumVersion(data []byte, pkg string) (string, bool) {
	best := ""
	for _, ln := range strings.Split(string(data), "\n") {
		fields := strings.Fields(ln)
		for i, field := range fields {
			if field != pkg && !strings.HasSuffix(field, "/"+pkg) {
				continue
			}
			for _, rest := range fields[i+1:] {
				v := strings.TrimSuffix(rest, "/go.mod")
				if !depVersionish.MatchString(v) {
					continue
				}
				if best == "" || cmpVersionStrings(v, best) > 0 {
					best = v
				}
			}
		}
	}
	if best == "" {
		return "", false
	}
	return best, true
}

// requirementsVersion finds an exact "name==version" pin; pip names compare
// case-insensitively with - and _ folded together. If the package is present
// with another specifier, it reports presence without an exact pin.
func requirementsVersion(lines []string, pkg string) (string, bool, bool) {
	want := normalizePkgName(pkg)
	present := false
	for _, ln := range lines {
		raw := strings.TrimSpace(ln)
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "-") {
			continue
		}
		name, rest, op, hasExtras, hasMarker, ok := splitRequirement(raw)
		if !ok {
			continue
		}
		if normalizePkgName(name) != want {
			continue
		}
		present = true
		if op != "==" || hasExtras || hasMarker {
			continue
		}
		v := strings.TrimSpace(rest)
		v = strings.TrimSpace(strings.SplitN(v, ",", 2)[0])
		v = strings.TrimRight(v, "\\")
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		return v, true, true
	}
	return "", false, present
}

func splitRequirement(line string) (name, rest, op string, hasExtras, hasMarker, ok bool) {
	// strip inline comment
	if i := strings.Index(line, " #"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if strings.Contains(line, ";") {
		hasMarker = true
		line = strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
	}
	ops := []string{"===", "==", "~=", "!=", "<=", ">=", "<", ">"}
	best := -1
	for _, cand := range ops {
		i := strings.Index(line, cand)
		if i < 0 {
			continue
		}
		if best < 0 || i < best || (i == best && len(cand) > len(op)) {
			best = i
			op = cand
		}
	}
	if best < 0 {
		return "", "", "", false, hasMarker, false
	}
	name = strings.TrimSpace(line[:best])
	rest = line[best+len(op):]
	if strings.Contains(name, "[") {
		hasExtras = true
	}
	name = stripRequirementName(name)
	if name == "" {
		return "", "", "", hasExtras, hasMarker, false
	}
	return name, rest, op, hasExtras, hasMarker, true
}

func stripRequirementName(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.IndexAny(name, "["); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimSpace(name)
	return name
}

var pkgNameNormalize = strings.NewReplacer("_", "-", ".", "-")

func normalizePkgName(s string) string {
	return pkgNameNormalize.Replace(strings.ToLower(s))
}

// specVersion strips range operators a manifest may carry ("^1.2.3",
// "~1.2", ">= 2.0") down to the version digits.
func specVersion(s string) string {
	s = strings.TrimLeft(strings.TrimSpace(s), "^~>=< ")
	return s
}

func packageJSONVersion(data []byte, pkg string) (string, bool) {
	var doc struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", false
	}
	if v, ok := doc.Dependencies[pkg]; ok {
		return specVersion(v), true
	}
	if v, ok := doc.DevDependencies[pkg]; ok {
		return specVersion(v), true
	}
	return "", false
}

func packageLockVersion(data []byte, pkg string) (string, bool) {
	var doc struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", false
	}
	if e, ok := doc.Packages["node_modules/"+pkg]; ok && e.Version != "" {
		return e.Version, true
	}
	if e, ok := doc.Dependencies[pkg]; ok && e.Version != "" {
		return e.Version, true
	}
	return "", false
}

func pipfileVersion(data []byte, pkg string) (string, bool) {
	var doc struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", false
	}
	want := normalizePkgName(pkg)
	for _, section := range []map[string]struct {
		Version string `json:"version"`
	}{doc.Default, doc.Develop} {
		for name, e := range section {
			if normalizePkgName(name) == want {
				return strings.TrimPrefix(e.Version, "=="), true
			}
		}
	}
	return "", false
}

// parseVersion splits a version into its leading numeric components:
// "v1.2.3" -> [1 2 3], "1.0.2u" -> [1 0 2]. A component with no leading
// digits ends the version.
func parseVersion(s string) ([]int, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return nil, false
	}
	var out []int
	for _, part := range strings.Split(s, ".") {
		i := 0
		for i < len(part) && part[i] >= '0' && part[i] <= '9' {
			i++
		}
		if i == 0 {
			break
		}
		n, err := strconv.Atoi(part[:i])
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out, len(out) > 0
}

// cmpVersionStrings compares versions component-wise; each component is
// its leading digits first, then any letter tail ("1.0.2t" < "1.0.2u").
// Missing trailing components compare as zero and unparseable input
// compares low, so it never looks fixed.
func cmpVersionStrings(a, b string) int {
	as := splitVersion(a)
	bs := splitVersion(b)
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y string
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		if c := cmpComponent(x, y); c != 0 {
			return c
		}
	}
	return 0
}

func splitVersion(s string) []string {
	s = strings.TrimSpace(s)
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	if s == "" {
		return nil
	}
	return strings.Split(s, ".")
}

func cmpComponent(a, b string) int {
	an, at := splitNumericPrefix(a)
	bn, bt := splitNumericPrefix(b)
	if an != bn {
		if an < bn {
			return -1
		}
		return 1
	}
	switch {
	case at < bt:
		return -1
	case at > bt:
		return 1
	}
	return 0
}

func splitNumericPrefix(s string) (int, string) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	n, _ := strconv.Atoi(s[:i])
	return n, s[i:]
}

func sameVersion(a, b string) bool {
	return cmpVersionStrings(a, b) == 0
}

// prevVersion decrements the last component of a dotted version, giving
// the latest release before a fix. It refuses versions ending in zero
// ("2.0" has no computable predecessor) and non-numeric tails.
func prevVersion(s string) (string, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	parts := strings.Split(s, ".")
	last, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil || last <= 0 {
		return "", false
	}
	for _, p := range parts[:len(parts)-1] {
		if _, err := strconv.Atoi(p); err != nil {
			return "", false
		}
	}
	parts[len(parts)-1] = strconv.Itoa(last - 1)
	return strings.Join(parts, "."), true
}

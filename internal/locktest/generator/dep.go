package generator

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

var rangePattern = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)*)\.\.v?([0-9][0-9A-Za-z.+\-]*)$`)

type depVersion struct{}

func (depVersion) Supports(r proof.Reproducer) bool { return r.Kind == "dep-version" }

func (g depVersion) Generate(_ context.Context, _ string, f finding.Finding, res proof.Result) (locktest.Test, error) {
	r := parseRecipe(*res.Reproducer)
	if r.path == "" {
		r.path = f.Location.Path
	}
	if r.path == "" {
		return locktest.Test{}, fmt.Errorf("finding %s: dep-version has no lockfile", f.ID)
	}
	if r.pkg == "" {
		r.pkg = f.Properties["package"]
	}
	if r.pkg == "" {
		return locktest.Test{}, fmt.Errorf("finding %s: dep-version has no package", f.ID)
	}
	m := rangePattern.FindStringSubmatch(strings.TrimSpace(r.between))
	if m == nil {
		return locktest.Test{}, fmt.Errorf("finding %s: invalid affected range %q", f.ID, r.between)
	}

	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString(header(f.ID, "dep-version", res.Reproducer.Command))
	fmt.Fprintf(&b, "file=%s\n", shellQuote(r.path))
	fmt.Fprintf(&b, "pkg=%s\n", shellQuote(r.pkg))
	fmt.Fprintf(&b, "lo=%s\n", shellQuote(m[1]))
	fmt.Fprintf(&b, "hi=%s\n", shellQuote(m[2]))
	fixed := normalizeFixedVersion(strings.TrimSpace(res.Reproducer.Files["fixed"]))
	if proof.MultiCopyLockfile(filepath.Base(r.path)) {
		fmt.Fprintf(&b, "fixed=%s\n", shellQuote(fixed))
		fixedVersions := normalizeFixedVersionList(res.Reproducer.Files["fixedVersions"])
		fmt.Fprintf(&b, "fixed_versions=%s\n", shellQuote(fixedVersions))
		b.WriteString(copiesScript(filepath.Base(r.path)))
	} else {
		fmt.Fprintf(&b, "fixed=%s\n", shellQuote(fixed))
		b.WriteString(versionScript)
	}
	content := b.String()

	t := locktest.Test{
		Path:    testName(f, "dep-version"),
		Content: []byte(content),
	}
	t.RunCmd = runCmd(t)
	return t, nil
}

var plainVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+\-]*$`)

// The generated comparators expect a digit-leading version, as the go.mod
// reader already strips the v from module pins. Keep the same whitelist after
// removing exactly one optional v so invalid fixed metadata is still ignored.
func normalizeFixedVersion(version string) string {
	version = strings.TrimPrefix(version, "v")
	if !plainVersion.MatchString(version) {
		return ""
	}
	return version
}

// Normalize every entry independently. As before, any invalid entry rejects
// the whole list, leaving the script to use the single fixed version or range.
func normalizeFixedVersionList(versions string) string {
	parts := strings.Split(versions, ",")
	for i, version := range parts {
		parts[i] = normalizeFixedVersion(version)
		if parts[i] == "" {
			return ""
		}
	}
	return strings.Join(parts, ",")
}

// awkCompare orders two version components for the awk scripts below:
// numbers by value, a pre-release ("-beta", "rc1") below the bare release,
// and other tails chunk by chunk so rc9 sorts below rc10.
const awkCompare = `function ispre(t) { return (t ~ /^-/ || t ~ /^(a|b|c|rc|alpha|beta|pre|preview|dev)[0-9]/) }
function natcmp(a, b,   x, y, dx, dy, xn, yn) {
  while (a != "" && b != "") {
    if (a ~ /^[0-9]/) match(a, /^[0-9]+/); else match(a, /^[^0-9]+/);
    x = substr(a, 1, RLENGTH); a = substr(a, RLENGTH + 1);
    if (b ~ /^[0-9]/) match(b, /^[0-9]+/); else match(b, /^[^0-9]+/);
    y = substr(b, 1, RLENGTH); b = substr(b, RLENGTH + 1);
    dx = (x ~ /^[0-9]/); dy = (y ~ /^[0-9]/);
    if (dx && dy) {
      xn = x; sub(/^0+/, "", xn); yn = y; sub(/^0+/, "", yn);
      if (length(xn) != length(yn)) return (length(xn) < length(yn)) ? -1 : 1;
      if (xn != yn) return (xn < yn) ? -1 : 1;
    } else if (x != y) return (x < y) ? -1 : 1;
  }
  if (a == "" && b == "") return 0;
  return (a == "") ? -1 : 1;
}
function comp(x, y,   xn, yn, xt, yt) {
  xn = x + 0; yn = y + 0;
  if (xn < yn) return -1;
  if (xn > yn) return 1;
  xt = x; sub(/^[0-9]*/, "", xt);
  yt = y; sub(/^[0-9]*/, "", yt);
  if (xt == yt) return 0;
  if (xt == "") return ispre(yt) ? 1 : -1;
  if (yt == "") return ispre(xt) ? -1 : 1;
  return natcmp(xt, yt);
}
`

// versionScript finds the pinned version for the exact package named in
// pkg, then exits non-zero while it sits in the affected range. When a
// fixed version is known, every version below it is treated as affected.
const versionScript = `ver_file="$file"
if [ "$(basename "$file")" = "go.sum" ] && [ -f "$(dirname "$file")/go.mod" ]; then
  ver_file="$(dirname "$file")/go.mod"
fi
if [ ! -f "$ver_file" ]; then
  echo "$ver_file not found; the pin cannot be checked" >&2
  exit 1
fi
ver=$(awk -v pkg="$pkg" -v file="$ver_file" -v lo="$lo" '
function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
function lower(s) { return tolower(s) }
function normpkg(s, t) { t = lower(trim(s)); gsub(/[\._-]+/, "-", t); return t }
function ver(s, t) {
  t = s
  gsub(/^[^0-9]*/, "", t)
  if (match(t, /[0-9]+(\.[0-9]+)*[0-9A-Za-z.+-]*/)) return substr(t, RSTART, RLENGTH)
  return ""
}
` + awkCompare + `function cmp(a, b,   ai, bi, n, i, r) {
  n = split(a, ai, "."); split(b, bi, ".");
  if (length(ai) > n) n = length(ai);
  if (length(bi) > n) n = length(bi);
  for (i = 1; i <= n; i++) {
    r = comp(ai[i], bi[i]);
    if (r != 0) return r;
  }
  return 0;
}
BEGIN { base = file; sub(/^.*\//, "", base); want = normpkg(pkg); best = "" }
base == "requirements.txt" {
  line = $0
  sub(/(^|[ \t])#.*/, "", line); sub(/;.*/, "", line); line = trim(line)
  if (line == "" || line ~ /^-/ || !match(line, /^[A-Za-z0-9._-]+/)) next
  name = substr(line, 1, RLENGTH)
  rest = substr(line, RLENGTH + 1)
  if (normpkg(name) != want) next
  sub(/\[[^]]*\]/, "", rest)
  # the pin or floor is the oldest version this line allows; without one
  # any version may be installed
  v = ""
  if (match(rest, /(===|==|>=|~=|>)[ \t]*v?[0-9]/)) v = ver(substr(rest, RSTART))
  print (v == "" ? "0" : v)
  exit
}
base == "go.mod" {
  line = $0
  sub(/\/\/.*$/, "", line)
  sub(/^[ \t]+/, "", line)
  n = split(line, f, /[ \t]+/)
  if (n == 0) next
  k = (f[1] == "require" || f[1] == "replace") ? 2 : 1
  if (f[1] == "exclude" || f[1] == "retract" || f[1] == "module" || f[1] == "go" || f[1] == "toolchain") next
  if (f[k] != pkg && substr(f[k], length(f[k]) - length(pkg)) != "/" pkg) next
  arrow = 0
  for (i = k; i <= n; i++) if (f[i] == "=>") { arrow = i; break }
  if (arrow == 0) {
    if (n > k && f[k + 1] ~ /^v?[0-9]/) req = f[k + 1]
    next
  }
  lv = ""; rv = ""
  if (arrow > k + 1 && f[k + 1] ~ /^v?[0-9]/) lv = f[k + 1]
  if (arrow + 2 <= n && f[arrow + 2] ~ /^v?[0-9]/) rv = f[arrow + 2]
  nrep++; rl[nrep] = lv; rr[nrep] = rv
  next
}
base == "go.sum" {
  n = split($0, f, /[ \t]+/)
  for (i = 1; i <= n; i++) {
    if (f[i] != pkg && substr(f[i], length(f[i]) - length(pkg)) != "/" pkg) continue
    for (j = i + 1; j <= n; j++) {
      v = f[j]
      sub(/\/go\.mod$/, "", v)
      if (v ~ /^v?[0-9]/) {
        vv = ver(v)
        if (vv != "" && (best == "" || cmp(vv, best) > 0)) best = vv
      }
    }
  }
  next
}
base == "Pipfile.lock" {
  if (match($0, /^[ \t]*"[^"]+"[ \t]*:[ \t]*\{/)) {
    name = $0
    sub(/^[ \t]*"/, "", name)
    sub(/".*$/, "", name)
    cur = name
    next
  }
  if (cur != "" && normpkg(cur) == want && match($0, /"version"[ \t]*:[ \t]*"[^"]+"/)) {
    val = $0
    sub(/.*"version"[ \t]*:[ \t]*"/, "", val)
    sub(/".*$/, "", val)
    v = ver(val)
    if (v != "") { print v; exit }
  }
  next
}
base == "composer.lock" {
  # every packages and packages-dev entry names its package before its version
  if (match($0, /^[ \t]*"name"[ \t]*:[ \t]*"[^"]+"/)) {
    cur = $0
    sub(/^[ \t]*"name"[ \t]*:[ \t]*"/, "", cur)
    sub(/".*$/, "", cur)
    next
  }
  if (!match($0, /^[ \t]*"version"[ \t]*:[ \t]*"[^"]+"/)) next
  val = $0
  sub(/^[ \t]*"version"[ \t]*:[ \t]*"/, "", val)
  sub(/".*$/, "", val)
  if (cur != pkg) { cur = ""; next }
  cur = ""
  v = ver(val)
  # a branch alias such as dev-main pins no comparable version: stay red
  if (v == "") { print (lo == "" ? "0" : lo); exit }
  print v
  exit
}
base == "package.json" {
  # a manifest may hold many pairs on one line, so look at each of them
  rest = $0
  while (match(rest, /"[^"]+"[ \t]*:[ \t]*(\{|"[^"]*")/)) {
    pre = substr(rest, 1, RSTART - 1)
    pair = substr(rest, RSTART, RLENGTH)
    rest = substr(rest, RSTART + RLENGTH)
    # skipped text may open or close a section: drop strings, count braces
    gsub(/"([^"\\]|\\.)*"/, "", pre)
    depth += gsub(/[{]/, "{", pre) - gsub(/[}]/, "}", pre)
    if (inoverrides && depth < overdepth) inoverrides = 0
    if (indeps && depth < depdepth) indeps = 0
    name = pair
    sub(/^"/, "", name)
    sub(/".*$/, "", name)
    if (pair ~ /\{$/) {
      depth++
      if (name == "overrides") { inoverrides = 1; overdepth = depth; indeps = 0 }
      else {
        indeps = (name == "dependencies" || name == "devDependencies" || name == "optionalDependencies" || name == "peerDependencies")
        if (indeps) { depdepth = depth; inoverrides = 0 }
      }
      continue
    }
    if (!(indeps || inoverrides) || name != pkg) continue
    val = pair
    sub(/^"[^"]+"[ \t]*:[ \t]*"/, "", val)
    sub(/"$/, "", val)
    # a flat overrides entry replaces the declared spec; a selector entry
    # only pins the package in its subtree, so it keeps company with the
    # declared pins
    if (inoverrides && depth == overdepth) flat = 1
    # only an exact version pins the package; a range such as "^4.17.0"
    # leaves the resolved version unproven
    if (val !~ /^[ \t]*=?v?[0-9]+(\.[0-9]+)*([-+][0-9A-Za-z.+-]*)?[ \t]*$/) {
      if (inoverrides) nrange = 1; else drange = 1
      continue
    }
    v = ver(val)
    if (v == "") continue
    # the lowest pin wins: a vulnerable copy anywhere keeps it vulnerable
    if (inoverrides && depth == overdepth) over = v
    else if (inoverrides) { if (nested == "" || cmp(v, nested) < 0) nested = v }
    else if (depver == "" || cmp(v, depver) < 0) depver = v
  }
  # braces after the last pair still move the section depth
  gsub(/"([^"\\]|\\.)*"/, "", rest)
  depth += gsub(/[{]/, "{", rest) - gsub(/[}]/, "}", rest)
  if (inoverrides && depth < overdepth) inoverrides = 0
  if (indeps && depth < depdepth) indeps = 0
  next
}
END {
  if (base == "go.mod") {
    for (r = 1; r <= nrep; r++) {
      if (rl[r] != "" && rl[r] != req) continue
      # a local-path replacement has no version: say so, never "no pin"
      if (rr[r] == "") { print "local"; exit }
      print ver(rr[r])
      exit
    }
    if (req != "") print ver(req)
    exit
  }
  if (flat) depver = over
  if (nested != "" && (depver == "" || cmp(nested, depver) < 0)) depver = nested
  # a range spec leaves the resolved version unproven; stay red
  if (nrange || (!flat && drange)) { print (lo == "" ? "0" : lo); exit }
  if (depver != "") { print depver; exit }
  if (best != "") print best
}
' "$ver_file") || {
  echo "awk could not read the pinned version from $ver_file" >&2
  exit 2
}
if [ "$ver" = "local" ]; then
  echo "$pkg is replaced by a local path; its version cannot be checked" >&2
  exit 1
fi
if [ -z "$ver" ]; then
  echo fixed
  exit 0
fi
awk -v v="$ver" -v lo="$lo" -v hi="$hi" -v fixed="$fixed" '
` + awkCompare + `function cmp(a, b,   ai, bi, n, i, r) {
  n = split(a, ai, "."); split(b, bi, ".");
  if (length(ai) > n) n = length(ai);
  if (length(bi) > n) n = length(bi);
  for (i = 1; i <= n; i++) {
    r = comp(ai[i], bi[i]);
    if (r != 0) return r;
  }
  return 0;
}
BEGIN {
  bad = 0
  if (fixed != "") bad = (cmp(v, lo) >= 0 && cmp(v, fixed) < 0)
  else bad = (cmp(v, lo) >= 0)
  if (bad) {
    if (fixed != "") printf "version %s still below fixed %s\n", v, fixed > "/dev/stderr";
    else if (cmp(v, hi) <= 0) printf "version %s still in affected range %s..%s\n", v, lo, hi > "/dev/stderr";
    else printf "version %s above the affected range; rescan to check it\n", v > "/dev/stderr";
    exit 1;
  }
}
'
echo fixed
`

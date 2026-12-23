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

var rangePattern = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)*)\.\.v?([0-9]+(?:\.[0-9]+)*)$`)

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
	fixed := res.Reproducer.Files["fixed"]
	if fixed != "" && !plainVersion.MatchString(fixed) {
		fixed = ""
	}
	if filepath.Base(r.path) == "package-lock.json" {
		fmt.Fprintf(&b, "fixed=%s\n", shellQuote(fixed))
		b.WriteString(lockfileScript)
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

var plainVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*`)

// lockfileScript reads the version of every copy of the package in a
// package-lock.json and exits non-zero while any copy is at least lo and
// below fixed (or, with no known fix, no higher than hi).
const lockfileScript = `if [ ! -f "$file" ]; then
  echo fixed
  exit 0
fi
awk -v pkg="$pkg" -v lo="$lo" -v hi="$hi" -v fixed="$fixed" '
function cmp(a, b,   ai, bi, n, m, i, x, y) {
  n = split(a, ai, "."); m = split(b, bi, ".");
  if (m > n) n = m;
  for (i = 1; i <= n; i++) {
    x = ai[i] + 0; y = bi[i] + 0;
    if (x < y) return -1;
    if (x > y) return 1;
  }
  return 0;
}
/^[ \t]*"[^"]*": *[{]/ {
  split($0, q, "\""); key = q[2]; want = "node_modules/" pkg
  tail = substr(key, length(key) - length(want))
  hit = (key == want || tail == "/" want || key == pkg)
  next
}
hit && /^[ \t]*"version":/ {
  split($0, q, "\""); v = q[4]; hit = 0
  if (cmp(v, lo) >= 0 && (fixed != "" ? cmp(v, fixed) < 0 : cmp(v, hi) <= 0)) {
    printf "version %s of %s is still vulnerable\n", v, pkg > "/dev/stderr"
    bad = 1
  }
}
END { exit bad }
' "$file"
echo fixed
`

// versionScript finds the pinned version for the exact package named in
// pkg, then exits non-zero while it sits in the affected range. When a
// fixed version is known, every version below it is treated as affected.
const versionScript = `ver=$(awk -v pkg="$pkg" -v file="$file" '
function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
function lower(s) { return tolower(s) }
function normpkg(s, t) { t = lower(trim(s)); gsub(/[\._-]+/, "-", t); return t }
function ver(s, t) {
  t = s
  gsub(/^[^0-9]*/, "", t)
  if (match(t, /[0-9]+(\.[0-9]+)*[0-9A-Za-z.\-+]*/)) return substr(t, RSTART, RLENGTH)
  return ""
}
BEGIN { base = file; sub(/^.*\//, "", base); want = normpkg(pkg) }
base == "requirements.txt" {
  line = $0
  sub(/#.*/, "", line); line = trim(line)
  if (line == "" || line ~ /^-/) next
  if (!match(line, /==/)) next
  name = substr(line, 1, RSTART - 1)
  rest = substr(line, RSTART + RLENGTH)
  sub(/[;\[].*$/, "", name)
  gsub(/[ \t]/, "", rest)
  if (normpkg(name) != want) next
  v = ver(rest)
  if (v != "") { print v; exit }
  next
}
base == "go.mod" || base == "go.sum" {
  n = split($0, f, /[ \t]+/)
  for (i = 1; i <= n; i++) {
    if (f[i] != pkg && substr(f[i], length(f[i]) - length(pkg)) != "/" pkg) continue
    for (j = i + 1; j <= n; j++) {
      v = f[j]
      sub(/\/go\.mod$/, "", v)
      if (v ~ /^v?[0-9]/) { print ver(v); exit }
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
base == "package.json" {
  if (match($0, /"[^"]+"[ \t]*:[ \t]*"[^"]+"/)) {
    name = $0
    sub(/^[ \t]*"/, "", name)
    sub(/".*$/, "", name)
    if (name != pkg) next
    val = $0
    sub(/^[^:]*:[ \t]*"/, "", val)
    sub(/".*$/, "", val)
    v = ver(val)
    if (v != "") { print v; exit }
  }
  next
}
' "$file" || true)
if [ -z "$ver" ]; then
  echo fixed
  exit 0
fi
awk -v v="$ver" -v lo="$lo" -v hi="$hi" -v fixed="$fixed" '
function cmp(a, b,   ai, bi, n, i, x, y) {
  n = split(a, ai, "."); split(b, bi, ".");
  if (length(ai) > n) n = length(ai);
  if (length(bi) > n) n = length(bi);
  for (i = 1; i <= n; i++) {
    x = ai[i] + 0; y = bi[i] + 0;
    if (x < y) return -1;
    if (x > y) return 1;
  }
  return 0;
}
BEGIN {
  bad = 0
  if (fixed != "") bad = (cmp(v, lo) >= 0 && cmp(v, fixed) < 0)
  else bad = (cmp(v, lo) >= 0 && cmp(v, hi) <= 0)
  if (bad) {
    if (fixed != "") printf "version %s still below fixed %s\n", v, fixed > "/dev/stderr";
    else printf "version %s still in affected range %s..%s\n", v, lo, hi > "/dev/stderr";
    exit 1;
  }
}
'
echo fixed
`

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
	if filepath.Base(r.path) == "package-lock.json" {
		fixed := res.Reproducer.Files["fixed"]
		if fixed != "" && !plainVersion.MatchString(fixed) {
			fixed = ""
		}
		fmt.Fprintf(&b, "fixed=%s\n", shellQuote(fixed))
		b.WriteString(lockfileScript)
	} else {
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

// versionScript finds the version on the package's lockfile line or in the
// few lines after it (package-lock.json keeps it on the next line), then
// exits non-zero while it sits between lo and hi (both inclusive).
const versionScript = `ver=$(awk -v pkg="$pkg" '
function ver(s) { if (match(s, /[0-9]+(\.[0-9]+)+/)) return substr(s, RSTART, RLENGTH); return "" }
!seen && (i = index($0, pkg)) {
  seen = NR
  v = ver(substr($0, 1, i - 1) substr($0, i + length(pkg)))
  if (v != "") { print v; exit }
  next
}
seen && NR <= seen + 4 { v = ver($0); if (v != "") { print v; exit } }
' "$file" || true)
if [ -z "$ver" ]; then
  echo fixed
  exit 0
fi
awk -v v="$ver" -v lo="$lo" -v hi="$hi" '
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
  if (cmp(v, lo) >= 0 && cmp(v, hi) <= 0) {
    printf "version %s still in affected range %s..%s\n", v, lo, hi > "/dev/stderr";
    exit 1;
  }
}
'
echo fixed
`

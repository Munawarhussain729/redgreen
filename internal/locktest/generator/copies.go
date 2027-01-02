package generator

import (
	"strings"
)

// copiesJudge is the awk shared by every multi-copy lockfile: each copy
// the reader finds is passed to judge, and the script exits non-zero when
// any copy is still below its fix.
const copiesJudge = `function cmp(a, b,   ai, bi, n, m, i, r) {
  n = split(a, ai, "."); m = split(b, bi, ".");
  if (m > n) n = m;
  for (i = 1; i <= n; i++) {
    r = comp(ai[i], bi[i]);
    if (r != 0) return r;
  }
  return 0;
}
function sameline(v, fv,   av, af) {
  split(v, av, "."); split(fv, af, ".")
  if ((av[1] + 0) != (af[1] + 0)) return 0
  if (length(av) > 1 && length(af) > 1) return ((av[2] + 0) == (af[2] + 0))
  return 1
}
function vulnerable(v,   m, i, fv, has_line) {
  if (fixed == "") return (cmp(v, lo) >= 0)
  has_line = 0
  for (i = 1; i <= nfix; i++) {
    fv = fixes[i]
    if (!sameline(v, fv)) continue
    has_line = 1
    if (cmp(v, fv) >= 0) return 0
  }
  if (has_line) return 1
  return (cmp(v, fixed) < 0)
}
function judge(v) {
  if (v == "" || !vulnerable(v)) return
  if (fixed == "" && cmp(v, hi) > 0)
    printf "version %s of %s is above the affected range; rescan to check it\n", v, pkg > "/dev/stderr"
  else
    printf "version %s of %s is still vulnerable\n", v, pkg > "/dev/stderr"
  bad = 1
}
`

// copiesBegin reads the fixed versions once.
const copiesBegin = `BEGIN {
  nfix = 0
  if (fixed_versions != "") nfix = split(fixed_versions, fixes, ",")
  else if (fixed != "") { fixes[1] = fixed; nfix = 1 }
  bad = 0
}
`

// packageLockRules reads the version of every copy of the package in a
// package-lock.json, after sed has split the file onto one key per line.
const packageLockRules = `/^[ \t]*"[^"]*": *[{]/ {
  split($0, q, "\""); key = q[2]; want = "node_modules/" pkg
  tail = substr(key, length(key) - length(want))
  hit = (key == want || tail == "/" want || key == pkg)
}
hit && /"version"[ \t]*:/ {
  line = $0
  sub(/.*"version"[ \t]*:[ \t]*"/, "", line)
  v = line
  sub(/".*$/, "", v)
  hit = 0
  judge(v)
}
`

// specRules are shared by pnpm and yarn: specname returns the name of a
// "name@spec" string, keeping a scoped name's leading @.
const specRules = `function specname(s,   p) {
  if (length(s) < 2) return ""
  p = index(substr(s, 2), "@")
  if (p == 0) return ""
  return substr(s, 1, p)
}
`

// pnpmRules reads the copies from the packages and snapshots sections.
const pnpmRules = `/^[^ #]/ { section = $0; sub(/:.*$/, "", section); next }
(section == "packages" || section == "snapshots") && /^  [^ ].*:$/ {
  key = $0; sub(/^  /, "", key); sub(/:$/, "", key); gsub("[\047\"]", "", key)
  sub(/^\//, "", key); sub(/\(.*$/, "", key)
  if (specname(key) == pkg) judge(substr(key, length(pkg) + 2))
}
`

// yarnRules reads the copies from a classic or berry yarn.lock: a header at
// column 0 names the specifiers, and the next version line is the copy.
const yarnRules = `/^[^ #]/ {
  hit = 0
  hdr = $0; sub(/:[ \t]*$/, "", hdr)
  n = split(hdr, specs, ",")
  for (i = 1; i <= n; i++) {
    s = specs[i]; gsub(/^[ \t"]+|[ \t"]+$/, "", s)
    if (specname(s) == pkg) hit = 1
  }
  next
}
hit && /^  version[ :]/ {
  v = $0; sub(/^  version:?[ \t]*/, "", v); gsub(/"/, "", v); gsub(/^[ \t]+|[ \t]+$/, "", v)
  hit = 0
  judge(v)
}
`

// tomlRules reads the copies from poetry.lock, uv.lock and Cargo.lock: each
// [[package]] block gives its name and version; other tables end the block.
const tomlRules = `function norm(s) { s = tolower(s); gsub(/[._]/, "-", s); return s }
function tomlval(line,   v) { v = line; sub(/^[^=]*=[ \t]*"/, "", v); sub(/".*$/, "", v); return v }
function tomlflush() {
  if (inpkg && nm != "" && vr != "" && norm(nm) == norm(pkg)) judge(vr)
  nm = ""; vr = ""
}
/^\[\[package\]\]$/ { tomlflush(); inpkg = 1; next }
/^\[/ { tomlflush(); inpkg = 0; next }
inpkg && /^name[ \t]*=[ \t]*"/ { nm = tomlval($0) }
inpkg && /^version[ \t]*=[ \t]*"/ { vr = tomlval($0) }
END { tomlflush() }
`

// copiesScript reads every copy of the package from a multi-copy lockfile
// and exits non-zero while any copy sits below its fix.
func copiesScript(base string) string {
	var b strings.Builder
	b.WriteString(`if [ ! -f "$file" ]; then
  echo "$file not found; the pin cannot be checked" >&2
  exit 1
fi
if [ ! -r "$file" ]; then
  echo "$file cannot be read; the pin cannot be checked" >&2
  exit 1
fi
`)
	args := `awk -v pkg="$pkg" -v lo="$lo" -v hi="$hi" -v fixed="$fixed" -v fixed_versions="$fixed_versions" '`
	var rules string
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json":
		b.WriteString(`sed 's/[{,]/&\
/g' "$file" | ` + args + "\n")
		rules = packageLockRules
	case "pnpm-lock.yaml":
		b.WriteString(args + "\n")
		rules = specRules + pnpmRules
	case "yarn.lock":
		b.WriteString(args + "\n")
		rules = specRules + yarnRules
	default:
		b.WriteString(args + "\n")
		rules = tomlRules
	}
	// a CRLF lockfile must read like any other
	b.WriteString("{ sub(/\\r$/, \"\") }\n" + awkCompare + copiesJudge + copiesBegin + rules + "END { exit bad }\n'")
	if base != "package-lock.json" && base != "npm-shrinkwrap.json" {
		b.WriteString(` "$file"`)
	}
	b.WriteString("\necho fixed\n")
	return b.String()
}

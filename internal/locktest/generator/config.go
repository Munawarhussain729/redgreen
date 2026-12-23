package generator

import (
	"context"
	"fmt"
	"strings"

	"github.com/Munawarhussain729/redgreen/internal/finding"
	"github.com/Munawarhussain729/redgreen/internal/locktest"
	"github.com/Munawarhussain729/redgreen/internal/proof"
)

type configGen struct{}

func (configGen) Supports(r proof.Reproducer) bool { return r.Kind == "config" }

func (g configGen) Generate(_ context.Context, _ string, f finding.Finding, res proof.Result) (locktest.Test, error) {
	r := *res.Reproducer
	kind := strings.TrimSpace(r.Files["kind"])
	path := strings.TrimSpace(r.Files["path"])
	if path == "" {
		path = f.Location.Path
	}
	if path == "" {
		return locktest.Test{}, fmt.Errorf("finding %s: config has no file", f.ID)
	}
	switch kind {
	case "dockerfile-user-root", "dockerfile-healthcheck-none", "workflow-permissions-write-all", "workflow-permissions-missing":
	default:
		return locktest.Test{}, fmt.Errorf("finding %s: unsupported config kind %q", f.ID, kind)
	}

	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString(header(f.ID, "config", r.Command))
	fmt.Fprintf(&b, "file=%s\n", shellQuote(path))
	fmt.Fprintf(&b, "kind=%s\n", shellQuote(kind))
	b.WriteString(configScript)

	content := b.String()
	t := locktest.Test{
		Path:    testName(f, "config"),
		Content: []byte(content),
	}
	t.RunCmd = runCmd(t)
	return t, nil
}

const configScript = `vuln() {
  _f="$1"
  awk -v kind="$kind" -v f="$_f" '
function ltrim(s) { sub(/^[ \t\r]+/, "", s); return s }
function rtrim(s) { sub(/[ \t\r]+$/, "", s); return s }
function trim(s) { return rtrim(ltrim(s)) }
function lower(s) { return tolower(s) }
function indent(s, n) { n = 0; while (n < length(s) && (substr(s,n+1,1) == " " || substr(s,n+1,1) == "\t")) n++; return n }
function strip_comment(s, i, out, inq, q, c) {
  out = ""; inq = 0; q = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s,i,1)
    if (inq) { out = out c; if (c == q) inq = 0; continue }
    if (c == "\"" || c == "\x27") { inq = 1; q = c; out = out c; continue }
    if (c == "#" && (i == 1 || substr(s,i-1,1) == " " || substr(s,i-1,1) == "\t")) break
    out = out c
  }
  sub(/[ \t]+$/, "", out)
  return out
}
function unquote(s) {
  s = trim(s)
  if (length(s) >= 2) {
    if ((substr(s,1,1) == "\"" && substr(s,length(s),1) == "\"") || (substr(s,1,1) == "\x27" && substr(s,length(s),1) == "\x27"))
      return substr(s,2,length(s)-2)
  }
  return s
}
function push_inst(kw, val, n) { n = ++inst_n; inst_kw[n] = kw; inst_val[n] = val }
function parse_dockerfile(    line, cur, cont, kw, rest, n, a) {
  inst_n = 0; cur = ""; cont = 0
  while ((getline line < f) > 0) {
    sub(/\r$/, "", line)
    if (cont) cur = cur " " trim(line); else cur = line
    if (cur ~ /\\[ \t]*$/) { sub(/\\[ \t]*$/, "", cur); cont = 1; continue }
    cont = 0
    line = trim(cur); cur = ""
    if (line == "" || substr(line,1,1) == "#") continue
    n = split(line, a, /[ \t]+/)
    if (n < 1) continue
    kw = toupper(a[1])
    if (kw !~ /^[A-Z]+$/) continue
    rest = line
    sub(/^[^ \t]+[ \t]*/, "", rest)
    push_inst(kw, trim(rest))
  }
  close(f)
}
function final_stage_start(    i, last) { last = 0; for (i = 1; i <= inst_n; i++) if (inst_kw[i] == "FROM") last = i; return last + 1 }
function docker_user_vuln(    i, start, last, val, name) {
  parse_dockerfile()
  start = final_stage_start(); last = ""
  for (i = start; i <= inst_n; i++) if (inst_kw[i] == "USER") last = inst_val[i]
  if (last == "") return 1
  val = trim(last)
  if (val ~ /\$/) return 0
  name = val; sub(/[: \t].*$/, "", name); name = trim(name)
  if (name == "") return 0
  if (name == "root" || name == "0") return 1
  return 0
}
function docker_healthcheck_vuln(    i, start, last, n, a) {
  parse_dockerfile()
  start = final_stage_start(); last = ""
  for (i = start; i <= inst_n; i++) if (inst_kw[i] == "HEALTHCHECK") last = inst_val[i]
  if (last == "") return 1
  n = split(trim(last), a, /[ \t]+/)
  if (n > 0 && lower(a[1]) == "none") return 1
  return 0
}
function add_top(key, rest,    n) { n = ++top_n; top_key[n]=key; top_rest[n]=rest; top_block_start[n]=block_n+1; top_block_end[n]=block_n }
function add_block(line,    n) { n = ++block_n; block_line[n]=line; top_block_end[top_n]=block_n }
function parse_workflow(    raw, line, key, rest) {
  top_n=0; block_n=0
  while ((getline raw < f) > 0) {
    sub(/\r$/, "", raw); line = raw
    if (trim(line) == "" || substr(trim(line),1,1) == "#") { if (top_n > 0 && indent(line) > 0) add_block(line); continue }
    if (indent(line) == 0 && line ~ /^[A-Za-z0-9_-]+:/) {
      rest=line; sub(/^[A-Za-z0-9_-]+:/, "", rest); key=line; sub(/:.*/, "", key)
      add_top(trim(key), trim(rest)); continue
    }
    if (top_n > 0) add_block(line)
  }
  close(f)
}
function top_index(key, i) { for (i=1;i<=top_n;i++) if (top_key[i]==key) return i; return 0 }
function block_line_at(idx,j) { return block_line[top_block_start[idx]+j-1] }
function block_len(idx) { return top_block_end[idx]-top_block_start[idx]+1 }
function min_block_indent(idx,    j,n,m,line) {
  m=-1; n=block_len(idx)
  for (j=1;j<=n;j++) { line=block_line_at(idx,j); if (trim(line)=="" || substr(trim(line),1,1)=="#") continue; if (m<0 || indent(line)<m) m=indent(line) }
  return m
}
function job_blocks(    idx,n,m,j,line,t,c,k) {
  job_n=0; idx=top_index("jobs"); if (idx==0) return; m=min_block_indent(idx); if (m<=0) return; n=block_len(idx)
  for (j=1;j<=n;j++) {
    line=block_line_at(idx,j); if (trim(line)=="" || substr(trim(line),1,1)=="#") continue; if (indent(line)!=m) continue
    t=trim(line); if (t !~ /^[A-Za-z0-9_.-]+:[ \t]*(#.*)?$/) continue
    job_n++; c=0
    for (k=j+1;k<=n;k++) { line=block_line_at(idx,k); if (trim(line)=="" || substr(trim(line),1,1)=="#") { c++; job_lines[job_n,c]=line; continue } if (indent(line)<=m) break; c++; job_lines[job_n,c]=line }
    job_count[job_n]=c
  }
}
function job_has_permissions(j,    k,line,t) { for (k=1;k<=job_count[j];k++) { line=job_lines[j,k]; t=trim(line); if (t ~ /^permissions:[ \t]*/ || t == "permissions:") return 1 } return 0 }
function workflow_vuln(    idx,val,j) {
  parse_workflow(); idx=top_index("permissions")
  if (idx > 0) { val=unquote(trim(strip_comment(top_rest[idx]))); if (val=="write-all") return 1; return 0 }
  job_blocks(); if (job_n==0) return 0
  for (j=1;j<=job_n;j++) if (!job_has_permissions(j)) return 1
  return 0
}
BEGIN {
  bad=0
  if (kind=="dockerfile-user-root") bad=docker_user_vuln()
  else if (kind=="dockerfile-healthcheck-none") bad=docker_healthcheck_vuln()
  else if (kind=="workflow-permissions-write-all" || kind=="workflow-permissions-missing") bad=workflow_vuln()
  else exit 2
  exit bad ? 10 : 0
}
' "$_f"
}

vuln() {
  _f="$1"
  awk -v kind="$kind" -v f="$1" '
function ltrim(s) { sub(/^[ \t\r]+/, "", s); return s }
function rtrim(s) { sub(/[ \t\r]+$/, "", s); return s }
function trim(s) { return rtrim(ltrim(s)) }
function lower(s) { return tolower(s) }
function indent(s, n) { n = 0; while (n < length(s) && (substr(s,n+1,1) == " " || substr(s,n+1,1) == "\t")) n++; return n }
function strip_comment(s, i, out, inq, q, c) {
  out = ""; inq = 0; q = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s,i,1)
    if (inq) {
      out = out c
      if (c == q) inq = 0
      continue
    }
    if (c == "\"" || c == "\x27") { inq = 1; q = c; out = out c; continue }
    if (c == "#" && (i == 1 || substr(s,i-1,1) == " " || substr(s,i-1,1) == "\t")) break
    out = out c
  }
  sub(/[ \t]+$/, "", out)
  return out
}
function unquote(s) {
  s = trim(s)
  if (length(s) >= 2) {
    if ((substr(s,1,1) == "\"" && substr(s,length(s),1) == "\"") || (substr(s,1,1) == "\x27" && substr(s,length(s),1) == "\x27"))
      return substr(s,2,length(s)-2)
  }
  return s
}
function push_inst(kw, val, n) { n = ++inst_n; inst_kw[n] = kw; inst_val[n] = val }
function parse_dockerfile(    line, cur, cont, kw, rest, n, a) {
  inst_n = 0; cur = ""; cont = 0
  while ((getline line < f) > 0) {
    sub(/\r$/, "", line)
    if (cont) cur = cur " " trim(line); else cur = line
    if (cur ~ /\\[ \t]*$/) { sub(/\\[ \t]*$/, "", cur); cont = 1; continue }
    cont = 0
    line = trim(cur); cur = ""
    if (line == "" || substr(line,1,1) == "#") continue
    n = split(line, a, /[ \t]+/)
    if (n < 1) continue
    kw = toupper(a[1])
    if (kw !~ /^[A-Z]+$/) continue
    rest = line
    sub(/^[^ \t]+[ \t]*/, "", rest)
    push_inst(kw, trim(rest))
  }
  close(f)
}
function final_stage_start(    i, last) { last = 0; for (i = 1; i <= inst_n; i++) if (inst_kw[i] == "FROM") last = i; return last + 1 }
function docker_user_vuln(    i, start, last, val, name) {
  parse_dockerfile()
  start = final_stage_start(); last = ""
  for (i = start; i <= inst_n; i++) if (inst_kw[i] == "USER") last = inst_val[i]
  if (last == "") return 1
  val = trim(last)
  if (val ~ /\$/) return 0
  name = val; sub(/[: \t].*$/, "", name); name = trim(name)
  if (name == "") return 0
  if (name == "root" || name == "0") return 1
  return 0
}
function docker_healthcheck_vuln(    i, start, last, n, a) {
  parse_dockerfile()
  start = final_stage_start(); last = ""
  for (i = start; i <= inst_n; i++) if (inst_kw[i] == "HEALTHCHECK") last = inst_val[i]
  if (last == "") return 1
  n = split(trim(last), a, /[ \t]+/)
  if (n > 0 && lower(a[1]) == "none") return 1
  return 0
}
function add_top(key, rest,    n) { n = ++top_n; top_key[n]=key; top_rest[n]=rest; top_block_start[n]=block_n+1; top_block_end[n]=block_n }
function add_block(line,    n) { n = ++block_n; block_line[n]=line; top_block_end[top_n]=block_n }
function parse_workflow(    raw, line, key, rest) {
  top_n=0; block_n=0
  while ((getline raw < f) > 0) {
    sub(/\r$/, "", raw); line = raw
    if (trim(line) == "" || substr(trim(line),1,1) == "#") { if (top_n > 0 && indent(line) > 0) add_block(line); continue }
    if (indent(line) == 0 && line ~ /^[A-Za-z0-9_-]+:/) {
      rest=line; sub(/^[A-Za-z0-9_-]+:/, "", rest); key=line; sub(/:.*/, "", key)
      add_top(trim(key), trim(rest)); continue
    }
    if (top_n > 0) add_block(line)
  }
  close(f)
}
function top_index(key, i) { for (i=1;i<=top_n;i++) if (top_key[i]==key) return i; return 0 }
function block_line_at(idx,j) { return block_line[top_block_start[idx]+j-1] }
function block_len(idx) { return top_block_end[idx]-top_block_start[idx]+1 }
function min_block_indent(idx,    j,n,m,line) {
  m=-1; n=block_len(idx)
  for (j=1;j<=n;j++) { line=block_line_at(idx,j); if (trim(line)=="" || substr(trim(line),1,1)=="#") continue; if (m<0 || indent(line)<m) m=indent(line) }
  return m
}
function job_blocks(    idx,n,m,j,line,t,c,k) {
  job_n=0; idx=top_index("jobs"); if (idx==0) return; m=min_block_indent(idx); if (m<=0) return; n=block_len(idx)
  for (j=1;j<=n;j++) {
    line=block_line_at(idx,j); if (trim(line)=="" || substr(trim(line),1,1)=="#") continue; if (indent(line)!=m) continue
    t=trim(line); if (t !~ /^[A-Za-z0-9_.-]+:[ \t]*(#.*)?$/) continue
    job_n++; c=0
    for (k=j+1;k<=n;k++) { line=block_line_at(idx,k); if (trim(line)=="" || substr(trim(line),1,1)=="#") { c++; job_lines[job_n,c]=line; continue } if (indent(line)<=m) break; c++; job_lines[job_n,c]=line }
    job_count[job_n]=c
  }
}
function job_has_permissions(j,    k,line,t) { for (k=1;k<=job_count[j];k++) { line=job_lines[j,k]; t=trim(line); if (t ~ /^permissions:[ \t]*/ || t == "permissions:") return 1 } return 0 }
function workflow_vuln(    idx,val,j) {
  parse_workflow(); idx=top_index("permissions")
  if (idx > 0) { val=unquote(trim(strip_comment(top_rest[idx]))); if (val=="write-all") return 1; return 0 }
  job_blocks(); if (job_n==0) return 0
  for (j=1;j<=job_n;j++) if (!job_has_permissions(j)) return 1
  return 0
}
BEGIN {
  bad=0
  if (kind=="dockerfile-user-root") bad=docker_user_vuln()
  else if (kind=="dockerfile-healthcheck-none") bad=docker_healthcheck_vuln()
  else if (kind=="workflow-permissions-write-all" || kind=="workflow-permissions-missing") bad=workflow_vuln()
  else exit 2
  exit bad ? 10 : 0
}
' "$_f"
}

if [ -f "$file" ]; then
  if vuln "$file"; then
    :
  else
    rc=$?
    if [ "$rc" -eq 10 ]; then
      echo "config issue still present: $kind" >&2
      exit 1
    fi
    exit "$rc"
  fi
  echo fixed
  exit 0
fi

# file missing: a renamed file with the same problem must not turn green
case "$kind" in
  dockerfile-user-root|dockerfile-healthcheck-none)
    candidates=$(find . -type f \( -name 'Dockerfile' -o -name 'Dockerfile.*' \) ! -path './.git/*' ! -path './.redgreen/*' ! -path './node_modules/*' 2>/dev/null || true)
    ;;
  workflow-permissions-write-all|workflow-permissions-missing)
    candidates=$(find .github/workflows -type f \( -name '*.yml' -o -name '*.yaml' \) ! -path './.git/*' ! -path './.redgreen/*' ! -path './node_modules/*' 2>/dev/null || true)
    ;;
  *)
    candidates=""
    ;;
esac

if [ -n "$candidates" ]; then
  echo "$candidates" | while IFS= read -r c; do
    [ -n "$c" ] || continue
    if vuln "$c"; then
      :
    else
      rc=$?
      if [ "$rc" -eq 10 ]; then
        echo "file moved, config issue still present: $kind" >&2
        exit 1
      fi
      exit "$rc"
    fi
  done
  rc=$?
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
fi

echo fixed
`

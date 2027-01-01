#!/bin/sh
# pattern: pat-1
# reproducer: grep -E fmt.Sprintf internal/db/query.go
set -eu
file='internal/db/query.go'
pattern='fmt\.Sprintf'
tree_count() {
  command -v find >/dev/null || { echo "find is not installed" >&2; exit 2; }
  rc=0
  LC_ALL=C grep "-$1" -- "$2" /dev/null || rc=$?
  if [ "$rc" -gt 1 ]; then
    exit "$rc"
  fi
  # BusyBox grep cannot skip binary files, so there they are searched too
  text=""
  if echo x | grep -qI x 2>/dev/null; then
    text="-I"
  fi
  echo $(($(LC_ALL=C find . -type d \( -name .git -o -name .redgreen -o -name node_modules \) -prune -o -type f -exec grep "-h$1" $text -- "$2" {} + 2>/dev/null | wc -l)))
}
if [ -f "$file" ]; then
  status=0
  count=$(LC_ALL=C grep -Ec -- "$pattern" "$file") || status=$?
  if [ "$status" -gt 1 ]; then
    exit "$status"
  fi
  if [ "$count" -gt 0 ]; then
    echo 'construct still present: fmt\.Sprintf' >&2
    exit 1
  fi
  flat=$(PATTERN="$pattern" awk '{ l = $0; sub(/\\[[:space:]]*$/, "", l); buf = buf l " " }
END {
  gsub(/[[:space:]]+/, " ", buf); n = 0
  while (length(buf) > 0 && match(buf, ENVIRON["PATTERN"])) {
    if (RLENGTH > 0) { n++; buf = substr(buf, RSTART + RLENGTH) }
    else { buf = substr(buf, RSTART + 1) }
  }
  print n
}' "$file")
  if [ "$flat" -gt 0 ]; then
    echo 'construct still present: fmt\.Sprintf (across lines)' >&2
    exit 1
  fi
  status=0
  here=$(LC_ALL=C grep -Ec -- "$pattern" "$file") || status=$?
  if [ "$status" -gt 1 ]; then
    exit "$status"
  fi
  tree=$(tree_count E "$pattern")
  outside=$((tree - here))
  if [ "$outside" -gt 0 ]; then
    echo 'file moved, construct still present: fmt\.Sprintf' >&2
    exit 1
  fi
else
  count=$(tree_count E "$pattern")
  if [ "$count" -gt 0 ]; then
    echo 'file moved, construct still present: fmt\.Sprintf' >&2
    exit 1
  fi
fi
echo fixed

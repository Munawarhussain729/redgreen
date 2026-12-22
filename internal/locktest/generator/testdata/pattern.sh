#!/bin/sh
# pattern: pat-1
# reproducer: grep -E fmt.Sprintf internal/db/query.go
set -eu
file='internal/db/query.go'
pattern='fmt\.Sprintf'
if re="$pattern" awk -v n=42 'NR==n && $0 ~ ENVIRON["re"] {found=1} END {exit found ? 0 : 1}' "$file"; then
  echo 'construct still present: fmt\.Sprintf' >&2
  exit 1
fi
echo fixed

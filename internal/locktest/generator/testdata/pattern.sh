#!/bin/sh
# pattern: pat-1
# reproducer: grep -E fmt.Sprintf internal/db/query.go
set -eu
file='internal/db/query.go'
pattern='fmt\.Sprintf'
if [ ! -f "$file" ]; then
  echo fixed
  exit 0
fi
status=0
count=$(LC_ALL=C grep -Ec -- "$pattern" "$file") || status=$?
if [ "$status" -gt 1 ]; then
  exit "$status"
fi
if [ "$count" -gt 0 ]; then
  echo 'construct still present: fmt\.Sprintf' >&2
  exit 1
fi
echo fixed

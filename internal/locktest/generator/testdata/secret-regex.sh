#!/bin/sh
# secret-regex: sec-1
# reproducer: grep -E [A-Z0-9]{20} config/app.yml
set -eu
file='config/app.yml'
pattern='[A-Z0-9]{20}'
if [ ! -f "$file" ]; then
  count=$(($(LC_ALL=C grep -rhEI --exclude-dir=.git --exclude-dir=.redgreen --exclude-dir=node_modules -- "$pattern" . 2>/dev/null | wc -l)))
  if [ "$count" -gt 0 ]; then
    echo 'file moved, still present: [A-Z0-9]{20}' >&2
    exit 1
  fi
  echo fixed
  exit 0
fi
status=0
count=$(LC_ALL=C grep -Ec -- "$pattern" "$file") || status=$?
if [ "$status" -gt 1 ]; then
  exit "$status"
fi
if [ "$count" -gt 0 ]; then
  echo 'still present: [A-Z0-9]{20}' >&2
  exit 1
fi
echo fixed

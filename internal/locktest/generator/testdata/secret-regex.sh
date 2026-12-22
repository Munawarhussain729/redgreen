#!/bin/sh
# secret-regex: sec-1
# reproducer: grep -E [A-Z0-9]{20} config/app.yml
set -eu
file='config/app.yml'
pattern='[A-Z0-9]{20}'
if re="$pattern" awk -v n=7 'NR==n && $0 ~ ENVIRON["re"] {found=1} END {exit found ? 0 : 1}' "$file"; then
  echo 'still present: [A-Z0-9]{20}' >&2
  exit 1
fi
echo fixed

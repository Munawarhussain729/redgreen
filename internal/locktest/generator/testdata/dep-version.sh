#!/bin/sh
# dep-version: dep-1
set -eu
file='go.mod'
pkg='golang.org/x/text'
lo='0.3.0'
hi='0.3.5'
ver=$(grep -F -- "$pkg" "$file" | sed -E 's/.*[vV]([0-9]+(\.[0-9]+)*).*/\1/' | head -n 1 || true)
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

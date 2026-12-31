#!/bin/sh
# Run every tests/test_*.mojo (or the ones named) against src/, one process each.
set -u
cd "$(dirname "$0")/.."
fail=0
if [ $# -gt 0 ]; then files=""; for t in "$@"; do files="$files tests/${t%.mojo}.mojo"; done
else files=$(ls tests/test_*.mojo); fi
for f in $files; do
  echo "== $f"
  if ! mojo run -I src "$f"; then echo "FAILED: $f"; fail=1; fi
done
if [ $# -eq 0 ]; then
  echo "== tests/shipped.sh"
  sh tests/shipped.sh || fail=1
fi
exit $fail

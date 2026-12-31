#!/bin/sh
# A program shipped with OpenSSL, outside its environment, loads its own copy:
# from next to the program, and from ../lib. Runs under `pixi run`.
set -eu
cd "$(dirname "$0")/.."
dir=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$dir"' EXIT
cat > "$dir/use.mojo" <<'M'
from tls import TlsConnector

def main() raises:
    _ = TlsConnector(verify=False)
    print("loaded")
M
mkdir -p "$dir/a/bin" "$dir/a/lib" "$dir/b"
mojo build -I src "$dir/use.mojo" -o "$dir/a/bin/use"
cp "$dir/a/bin/use" "$dir/b/use"
if [ "$(uname)" = Darwin ]; then libs="libssl.3.dylib libcrypto.3.dylib"
else libs="libssl.so.3 libcrypto.so.3"; fi
for l in $libs; do
  cp "$CONDA_PREFIX/lib/$l" "$dir/a/lib/"
  cp "$CONDA_PREFIX/lib/$l" "$dir/b/"
done
unset CONDA_PREFIX
check() { # program, the directory its OpenSSL must come from
  (cd / && LD_DEBUG=files DYLD_PRINT_LIBRARIES=1 "$1" > "$dir/log" 2>&1) || { tail -5 "$dir/log"; exit 1; }
  for l in $libs; do
    grep -qF "$2/$l" "$dir/log" || { echo "FAILED: $1 didn't load $2/$l"; exit 1; }
  done
  echo "pass: OpenSSL from ${2#"$dir"/}"
}
check "$dir/a/bin/use" "$dir/a/lib"
check "$dir/b/use" "$dir/b"

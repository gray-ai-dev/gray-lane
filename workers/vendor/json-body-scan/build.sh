#!/usr/bin/env bash
# Rebuilds workers/vendor/json-body-scan: the single-pass streaming JSON body scanner
# (@gray/json's WASM body scan), from the no_std Rust source in this directory, with a pinned
# toolchain, and checks the result byte for byte against the committed module.
#
#   build.sh           build into $JSON_BODY_SCAN_BUILD_DIR (default
#                      $TMPDIR/json-body-scan-build) and compare with the vendored file
#   build.sh --write   build and copy the .wasm over the vendored file (and rewrite SHA256SUMS)
#
# Needs: rustup, shasum (or sha256sum). The crate has zero external dependencies, so cargo
# makes no network request once rustc 1.97.0 + wasm32-unknown-unknown are installed.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${JSON_BODY_SCAN_BUILD_DIR:-${TMPDIR:-/tmp}/json-body-scan-build}"
WRITE=0
[[ "${1:-}" == "--write" ]] && WRITE=1

# --- pins -------------------------------------------------------------------------------------
# Same pinned toolchain as workers/vendor/relay-policy-wasmi and workers/vendor/rregex-nowee:
# rustc 1.97.0 with its wasm32-unknown-unknown standard library.
RUST_TOOLCHAIN=1.97.0
ARTIFACT=json_body_scan.wasm

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

if ! rustup toolchain list | grep -q "^${RUST_TOOLCHAIN}-"; then
  rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --target wasm32-unknown-unknown
fi
if ! rustup target list --installed --toolchain "$RUST_TOOLCHAIN" | grep -qx wasm32-unknown-unknown; then
  rustup target add --toolchain "$RUST_TOOLCHAIN" wasm32-unknown-unknown
fi

mkdir -p "$OUT/tools" "$OUT/cargo-home"

# cargo mixes `rustc -vV` (which names the host) into -C metadata; fix the reported host so macOS
# arm64 and Linux x86_64 emit identical bytes.
REAL_RUSTC="$(rustup which --toolchain "$RUST_TOOLCHAIN" rustc)"
cat > "$OUT/tools/rustc" <<WRAP
#!/bin/sh
if [ "\$1" = "-vV" ]; then "$REAL_RUSTC" -vV | sed 's/^host: .*/host: x86_64-unknown-linux-gnu/'; exit 0; fi
exec "$REAL_RUSTC" "\$@"
WRAP
chmod +x "$OUT/tools/rustc"

(
  cd "$HERE"
  CARGO_HOME="$OUT/cargo-home" \
  CARGO_TARGET_DIR="$OUT/target" \
  CARGO_INCREMENTAL=0 \
  RUSTC="$OUT/tools/rustc" \
  RUSTFLAGS="-C target-feature=+simd128 --remap-path-prefix=$HERE=/json-body-scan --remap-path-prefix=$OUT/cargo-home=/cargo" \
    rustup run "$RUST_TOOLCHAIN" cargo build --locked --offline --lib --release --target wasm32-unknown-unknown
)

BUILT="$OUT/target/wasm32-unknown-unknown/release/$ARTIFACT"
if [[ ! -f "$BUILT" ]]; then
  echo "build.sh: cargo did not produce $BUILT" >&2
  exit 1
fi

# Verify the local checkout and build directories were remapped out of the binary.
if grep -aFq "$HERE" "$BUILT" || grep -aFq "$OUT" "$BUILT"; then
  echo "build.sh: unmapped build path leaked into $BUILT" >&2
  exit 1
fi

if [[ "$WRITE" == 1 ]]; then
  cp "$BUILT" "$HERE/$ARTIFACT"
fi

got="$(sha256 "$BUILT")"
want="$(sha256 "$HERE/$ARTIFACT" 2>/dev/null || true)"
if [[ "$got" != "$want" ]]; then
  echo "build.sh: the build is $got, the vendored module is $want; the toolchain or a source differs" >&2
  exit 1
fi
echo "json_body_scan.wasm matches ($got)"

if [[ "$WRITE" == 1 ]]; then
  (cd "$HERE" && for f in "$ARTIFACT" LICENSE Cargo.toml Cargo.lock src/lib.rs build.sh; do echo "$(sha256 "$f")  $f"; done > SHA256SUMS)
fi

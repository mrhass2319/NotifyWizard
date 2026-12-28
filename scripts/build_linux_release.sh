#!/bin/sh
# Build static Linux release tarballs for x86_64 and aarch64 (musl).
# Requires: zig, cargo-zigbuild, rustup targets x86_64/aarch64-unknown-linux-musl.
set -eu
cd "$(dirname "$0")/.."
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
mkdir -p dist
rm -f dist/SHA256SUMS
for ARCH in x86_64 aarch64; do
  T=$ARCH-unknown-linux-musl
  rustup target add "$T" >/dev/null
  cargo zigbuild --release --locked -p notifywizard --target "$T"
  NAME=notifywizard-$VER-linux-$ARCH
  STAGE=dist/$NAME
  rm -rf "$STAGE"; mkdir -p "$STAGE"
  cp "target/$T/release/notifywizard" "$STAGE/notifywizard-linux-$ARCH"
  cp packaging/linux/* docs/LINUX_INSTALL.md README.md LICENSE NOTICE "$STAGE/"
  (cd "$STAGE" && sha "notifywizard-linux-$ARCH" > SHA256SUMS)
  COPYFILE_DISABLE=1 tar --no-xattrs -C dist -czf "dist/$NAME.tar.gz" "$NAME"
  cp "$STAGE/notifywizard-linux-$ARCH" dist/
  rm -rf "$STAGE"
done
(cd dist && sha ./*.tar.gz notifywizard-linux-* | sed 's# \./# #' > SHA256SUMS)
cat dist/SHA256SUMS

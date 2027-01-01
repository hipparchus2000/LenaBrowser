#!/bin/bash
# Build Windows binary + NSIS installer. Unsigned:
# signing is Jeff's gate (see README.md in this folder).
set -eu
cd "$(dirname "$0")/../.."
export PATH="$HOME/.cargo/bin:$PATH"
rustup target add x86_64-pc-windows-gnu
RUSTFLAGS="-D warnings" cargo +stable build --release \
  --target x86_64-pc-windows-gnu
makensis packaging/windows/lenabrowser.nsi
ls -la dist/LenaBrowser-Setup.exe

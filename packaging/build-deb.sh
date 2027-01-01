#!/bin/bash
# Build unsigned .deb + tarball. Signing/release is Jeff's
# gate; nothing here publishes anything.
set -eu
cd "$(dirname "$0")/.."
VERSION=$(grep '^version' Cargo.toml | head -1 | cut -d'"' -f2)
STAGE=$(mktemp -d)
mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/bin" \
  "$STAGE/usr/share/applications" "$STAGE/usr/share/doc/lenabrowser"
install -m755 target/release/lenabrowser "$STAGE/usr/bin/lenabrowser"
install -m644 packaging/lenabrowser.desktop \
  "$STAGE/usr/share/applications/lenabrowser.desktop"
install -m644 README.md "$STAGE/usr/share/doc/lenabrowser/README.md"
cat > "$STAGE/DEBIAN/control" <<EOF
Package: lenabrowser
Version: $VERSION
Section: web
Priority: optional
Architecture: amd64
Depends: libssl3, libc6
Maintainer: LenaOS Team
Description: LenaBrowser alpha - LenaOS own browser engine on Linux
 Own HTML/CSS/layout/JS/render engine, host TLS (OpenSSL).
 Single process, not sandboxed yet: alpha, honestly labelled.
 The user chooses whether it is their default browser.
EOF
chmod -R a+rX "$STAGE"
mkdir -p dist
dpkg-deb --build --root-owner-group "$STAGE" \
  "dist/lenabrowser_${VERSION}_amd64.deb"
tar -czf "dist/lenabrowser-${VERSION}-linux-x86_64.tar.gz" \
  -C target/release lenabrowser -C ../.. README.md \
  packaging/lenabrowser.desktop
(cd dist && sha256sum ./* > SHA256SUMS.txt)
ls -la dist/

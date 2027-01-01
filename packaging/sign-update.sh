#!/bin/bash
# Sign a LenaBrowser update manifest (Jeff's release gate).
# Usage: sign-update.sh VERSION ARTEFACT_URL ARTEFACT_FILE KEY_PEM
# Key generation (once, keep the private key offline):
#   openssl genpkey -algorithm ed25519 -out lenabrowser-release.pem
#   openssl pkey -in lenabrowser-release.pem -pubout -outform DER \
#     | tail -c 32 | xxd -p -c 64   # -> RELEASE_PUBKEY_HEX
set -eu
VERSION=$1; URL=$2; FILE=$3; KEY=$4
SHA=$(sha256sum "$FILE" | cut -d' ' -f1)
CANONICAL=$(printf 'lenabrowser-update\n%s\n%s\n%s\n' \
  "$VERSION" "$URL" "$SHA")
SIG=$(printf '%s' "$CANONICAL" | \
  openssl pkeyutl -sign -inkey "$KEY" -rawin | xxd -p -c 256)
printf '{"version":"%s","url":"%s","sha256":"%s","signature":"%s"}\n' \
  "$VERSION" "$URL" "$SHA" "$SIG"

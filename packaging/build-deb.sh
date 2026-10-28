#!/bin/sh
# Build dist/gb20x-unlock_0.1.0~experimental1_amd64.deb from deb/ tree.
# Prefers dpkg-deb (--root-owner-group). Fallback: direct ar/tar
# construction with identical layout — ar members in order
# debian-binary, control.tar.gz, data.tar.xz; all payload files
# root:root (numeric 0:0) in the tarballs.
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="$ROOT/deb"
OUT="${1:-$ROOT/../../dist/gb20x-unlock_0.1.0~experimental1_amd64.deb}"
mkdir -p "$(dirname "$OUT")"

# DEBIAN/md5sums: paths relative to /, matching the data payload
( cd "$SRC" && find usr -type f -exec md5sum {} + ) > "$SRC/DEBIAN/md5sums"

chmod 755 "$SRC/DEBIAN" "$SRC/usr/bin/gb20x-unlock"
chmod 644 "$SRC/DEBIAN/control" "$SRC/DEBIAN/md5sums" \
          "$SRC/usr/share/doc/gb20x-unlock/copyright" \
          "$SRC/usr/share/man/man1/gb20x-unlock.1"

if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --root-owner-group --build "$SRC" "$OUT"
    exit 0
fi

echo "NOTE: dpkg-deb absent; building via ar+tar (byte-compatible layout)" >&2
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
TARFLAGS='--owner=0 --group=0 --numeric-owner --mtime=@1704067200 --format=gnu'
tar -C "$SRC/DEBIAN" $TARFLAGS -cf "$TMP/control.tar" .
gzip -9n -c "$TMP/control.tar" > "$TMP/control.tar.gz"
tar -C "$SRC" $TARFLAGS --exclude=DEBIAN -cf "$TMP/data.tar" usr
xz -6 -c "$TMP/data.tar" > "$TMP/data.tar.xz"
echo "2.0" > "$TMP/debian-binary"
rm -f "$OUT"
ar rD "$OUT" "$TMP/debian-binary" "$TMP/control.tar.gz" "$TMP/data.tar.xz"
echo "built $OUT"

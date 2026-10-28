#!/bin/sh
# Rebuild dist/gb20x-unlock-0.1.0-experimental1-x86_64.AppImage from the
# appdir/ tree. Rerunnable on any machine with appimagetool (place it at
# scratch/appimagetool-x86_64.AppImage or pass TOOL=/path/to/appimagetool).
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOOL="${TOOL:-$ROOT/scratch/appimagetool-x86_64.AppImage}"
APPDIR="$ROOT/app/packaging/appdir"
OUT="$ROOT/dist/gb20x-unlock-0.1.0-experimental1-x86_64.AppImage"
[ -x "$TOOL" ] || { echo "appimagetool not found at $TOOL (set TOOL=...)" >&2; exit 1; }
EXTRACT_RUN=""
"$TOOL" --appimage-extract-and-run --version >/dev/null 2>&1 && EXTRACT_RUN="--appimage-extract-and-run"
ARCH=x86_64 "$TOOL" $EXTRACT_RUN "$APPDIR" "$OUT"

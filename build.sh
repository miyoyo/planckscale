#!/bin/bash
# Build planckscale for Linux x86_64
# Requires: zig (0.14+ or master)
set -e
cd "$(dirname "$0")"

MODE="${1:-fast}"

case "$MODE" in
  fast)
    echo "Building (ReleaseFast)..."
    zig build-exe -OReleaseFast planckscale.zig -fno-llvm -fno-lld
    strip planckscale
    ;;
  small)
    echo "Building (ReleaseSmall)..."
    zig build-exe -OReleaseSmall planckscale.zig -fno-llvm -fno-lld
    strip planckscale
    ;;
  debug)
    echo "Building (Debug)..."
    zig build-exe -ODebug planckscale.zig -fno-llvm -fno-lld
    ;;
  *)
    echo "Usage: ./build.sh [fast|small|debug]"
    exit 1
    ;;
esac

ls -lh planckscale
echo "Done."

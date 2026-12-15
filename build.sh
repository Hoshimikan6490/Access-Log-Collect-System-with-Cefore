#!/bin/bash

# Usage: ./build.sh [--enable-csmgr]
#   --enable-csmgr  also builds csmgrd and its tools (needed for CS_MODE=2)

set -e

CONFIGURE_OPTS=(--enable-cache --enable-debug)

for arg in "$@"; do
    case "${arg}" in
        --enable-csmgr) CONFIGURE_OPTS+=("${arg}") ;;
        *) echo "Usage: $0 [--enable-csmgr]" >&2; exit 1 ;;
    esac
done

echo "=== Install dependencies ==="

sudo apt update
sudo apt install -y \
    build-essential \
    autoconf \
    automake \
    libtool \
    pkg-config \
    git

echo "=== Clean previous build ==="

make distclean >/dev/null 2>&1 || true

echo "=== Configure ==="

autoconf
automake
./configure "${CONFIGURE_OPTS[@]}"

echo "=== Build ==="

sudo make

echo "=== Install ==="

sudo make install
sudo ldconfig

echo "=== Done ==="

echo "Check cache mode with:"
echo "  cefstatus"

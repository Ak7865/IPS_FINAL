#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KRAP3_SRC="$SCRIPT_DIR/krap3"
DIST_DIR="$SCRIPT_DIR/dist"
PKG_NAME="krap3-package.tar.gz"

echo "=================================================================="
echo "  Building KRAP3 Self-Contained Appliance Package"
echo "=================================================================="

# 1. Compile krap3 binary
echo "🔨 Compiling krap3 executable..."
cd "$KRAP3_SRC"
CGO_ENABLED=1 go build -ldflags="-w -s" -o krap3 .

# 2. Prepare clean staging directory
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR/stage"

echo "📦 Assembling binaries, vendors, scripts, and web UI..."
# Copy krap3 binary
cp "$KRAP3_SRC/krap3" "$DIST_DIR/stage/krap3"
chmod +x "$DIST_DIR/stage/krap3"

# Copy web dashboard
cp -r "$KRAP3_SRC/web" "$DIST_DIR/stage/web"

# Copy blockchain structure (bin, data templates, scripts)
mkdir -p "$DIST_DIR/stage/blockchain/bin" \
         "$DIST_DIR/stage/blockchain/data" \
         "$DIST_DIR/stage/blockchain/scripts"

cp -r "$KRAP3_SRC/blockchain/bin/"* "$DIST_DIR/stage/blockchain/bin/"
cp "$KRAP3_SRC/blockchain/data/core.yaml" "$DIST_DIR/stage/blockchain/data/"
cp "$KRAP3_SRC/blockchain/data/orderer.yaml" "$DIST_DIR/stage/blockchain/data/"
cp -r "$KRAP3_SRC/blockchain/scripts/"* "$DIST_DIR/stage/blockchain/scripts/"

# Make all executables and scripts executable
chmod +x "$DIST_DIR/stage/blockchain/bin/"*
chmod +x "$DIST_DIR/stage/blockchain/scripts/"*.sh

# 3. Create compressed distribution tarball
echo "📦 Packing into $PKG_NAME..."
tar -czf "$DIST_DIR/$PKG_NAME" -C "$DIST_DIR/stage" .

# Also copy into krap3/ build context for Docker
cp "$DIST_DIR/$PKG_NAME" "$KRAP3_SRC/$PKG_NAME"

# Clean up stage
rm -rf "$DIST_DIR/stage"

SIZE=$(du -h "$DIST_DIR/$PKG_NAME" | cut -f1)
echo "=================================================================="
echo "✔ Successfully generated: $DIST_DIR/$PKG_NAME ($SIZE)"
echo "✔ Placed package into Docker context: $KRAP3_SRC/$PKG_NAME"
echo "=================================================================="

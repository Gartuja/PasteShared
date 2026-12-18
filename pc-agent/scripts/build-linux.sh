#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$ROOT_DIR"
echo "Compilando PasteShared (Release) para Linux..."
if [ "${1:-}" = "--headless" ]; then
  cargo build --release --no-default-features
else
  cargo build --release
fi

mkdir -p "$ROOT_DIR/dist"
cp "$ROOT_DIR/target/release/pasteshared" "$ROOT_DIR/dist/pasteshared"
chmod +x "$ROOT_DIR/dist/pasteshared"
echo "Binário gerado em: $ROOT_DIR/dist/pasteshared"

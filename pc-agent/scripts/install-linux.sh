#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
BIN_SRC="$ROOT_DIR/dist/pasteshared"

if [ ! -f "$BIN_SRC" ]; then
  "$SCRIPT_DIR/build-linux.sh"
fi

INSTALL_DIR="${HOME}/.local/bin"
mkdir -p "$INSTALL_DIR"
cp "$BIN_SRC" "$INSTALL_DIR/pasteshared"
chmod +x "$INSTALL_DIR/pasteshared"

echo "Instalado em: $INSTALL_DIR/pasteshared"
echo "Execute 'pasteshared' para abrir a interface visual ou 'pasteshared service install' para iniciar no login."

#!/usr/bin/env bash
set -euo pipefail

DEST="${HOME}/.local/bin/proxydoc"
mkdir -p "$(dirname "$DEST")"
curl -fsSL "https://github.com/haonan-ai/proxydoc/releases/latest/download/proxydoc.pyz" -o "$DEST"
chmod +x "$DEST"
echo "Installed proxydoc to $DEST"
"$DEST" --version

#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
ARCH="$(uname -m)"
BIN="$ROOT/zcode-cred-tool-linux-x64"
if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
  BIN="$ROOT/zcode-cred-tool-linux-arm64"
fi
chmod +x "$BIN" 2>/dev/null || true

if [ "${1:-}" = "--cli" ] || [ "${1:-}" = "import" ]; then
  shift
  FILE="${1:-$ROOT/zcode-proxy-credential.json}"
  exec "$BIN" import "$FILE"
fi

if [ "${1:-}" != "" ] && [ -f "$1" ]; then
  exec "$BIN" import "$1"
fi

echo "Opening local UI (Linux import)..."
exec "$BIN" ui

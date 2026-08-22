#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
ARCH="$(uname -m)"
BIN="$ROOT/zcode-cred-tool-linux-x64"
if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
  BIN="$ROOT/zcode-cred-tool-linux-arm64"
fi
chmod +x "$BIN" 2>/dev/null || true
exec "$BIN" ui

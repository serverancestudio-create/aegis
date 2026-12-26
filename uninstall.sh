#!/usr/bin/env bash
# AEGIS uninstaller — removes launcher, desktop entry and .venv.
# Your data (~/.local/share/aegis), evidence, reports and sources are kept.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

rm -f "$HOME/.local/bin/aegis"
rm -f "$HOME/.local/share/applications/aegis.desktop"
if [ -d "$DIR/.venv" ]; then
  rm -rf "$DIR/.venv"
  echo "Removed $DIR/.venv"
fi
echo "AEGIS uninstalled (data in ~/.local/share/aegis and project files kept)."

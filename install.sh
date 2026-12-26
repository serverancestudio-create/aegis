#!/usr/bin/env bash
# AEGIS installer — virtual environment + launcher + desktop entry. No sudo.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

echo "[1/4] Creating virtual environment (.venv, reusing system PySide6)"
python3 -m venv --system-site-packages .venv

echo "[2/4] Checking pinned requirements (PySide6==6.12.1)"
# Offline-first: use an already available PySide6 (system site-packages)
# without touching the network. Only if it is missing fall back to pip.
if ! ./.venv/bin/python -c "import PySide6" 2>/dev/null; then
  ./.venv/bin/python -m pip install --disable-pip-version-check \
      --timeout 30 --retries 2 -r requirements.txt --quiet 2>/dev/null || true
fi
if ! ./.venv/bin/python -c "import PySide6" 2>/dev/null; then
  echo "PySide6 missing. Run: ./.venv/bin/python -m pip install PySide6==6.12.1"
  exit 1
fi
./.venv/bin/python -c "import PySide6; print('PySide6', PySide6.__version__)"

echo "[3/4] Creating launcher (~/.local/bin/aegis) and desktop entry"
mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications"
cat > "$HOME/.local/bin/aegis" <<EOF
#!/usr/bin/env bash
exec "$DIR/.venv/bin/python" "$DIR/app/main.py" "\$@"
EOF
chmod +x "$HOME/.local/bin/aegis"
sed "s|@PROJECT_DIR@|$DIR|g" "$DIR/packaging/aegis.desktop" \
  > "$HOME/.local/share/applications/aegis.desktop"

echo "[4/4] Verification (aegis doctor)"
"$HOME/.local/bin/aegis" doctor

echo
echo "Installed. Start with:  aegis gui   (or AEGIS in your applications menu)"

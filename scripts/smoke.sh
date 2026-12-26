#!/usr/bin/env bash
# AEGIS smoke check: runs the full test suite and the doctor report.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DIR"
echo "== tests =="
python3 -m unittest discover -s tests 2>&1 | tail -3
echo "== doctor =="
python3 app/main.py doctor | head -12
echo "SMOKE OK"

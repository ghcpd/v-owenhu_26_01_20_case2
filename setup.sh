#!/usr/bin/env bash
set -euo pipefail
python3 -m venv .venv 2>/dev/null || true
if [ -d .venv ]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi
pip install --upgrade pip
pip install -r requirements.txt

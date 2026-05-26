#!/usr/bin/env bash
# 0x3 OSINT Framework - local dev setup
set -euo pipefail

PYTHON="${PYTHON:-python3}"

echo "==> Creating virtualenv (.venv)"
$PYTHON -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

echo "==> Upgrading pip"
pip install --upgrade pip

echo "==> Installing 0x3-osint-framework (editable + dev extras)"
pip install -e ".[dev]"

echo "==> Copying example env file"
if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
fi

mkdir -p .cache output

echo ""
echo "Setup complete."
echo "Activate the venv:  source .venv/bin/activate"
echo "Run the CLI:        0x3-osint --help"
echo "Run the portal:     make run-portal"

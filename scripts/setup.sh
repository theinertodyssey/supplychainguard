#!/usr/bin/env bash
set -euo pipefail

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pip install -e .

if [ ! -f .env ]; then
  cp .env.example .env
fi

pytest
echo "Setup complete! Run: source .venv/bin/activate && python -m supplychainguard serve"

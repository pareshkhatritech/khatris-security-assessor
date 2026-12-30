#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -x .venv/bin/python ]]; then
  echo "Missing .venv. Create it with: python3 -m venv .venv" >&2
  exit 1
fi
if ! .venv/bin/python -c 'from PySide6.QtWebEngineWidgets import QWebEngineView' >/dev/null 2>&1; then
  echo "Qt desktop dependencies are missing." >&2
  echo "Install them with: .venv/bin/python -m pip install -r requirements-desktop.txt" >&2
  exit 2
fi
exec .venv/bin/python desktop_app.py "$@"

#!/usr/bin/env bash
# Complete localhost demonstration: no root, no packet capture, no firewall
# changes, no traffic leaving this host. See `mirage demo --help`.
set -euo pipefail
cd "$(dirname "$0")/.."
if command -v mirage >/dev/null; then
  exec mirage demo "$@"
fi
PYTHONPATH=src exec "${PYTHON:-python3}" -m mirage demo "$@"

#!/usr/bin/env bash
# Seal (archive + rotate) the Mirage evidence log into an authenticated,
# encrypted archive. Stop the daemon first: it holds the chain head in memory.
#
# Usage: sudo ./scripts/seal.sh
#   Prompts for the archive passphrase (or set MIRAGE_PASS and run `sudo -E`).
#   MIRAGE_DIR  evidence directory (default /var/lib/mirage)
set -euo pipefail

V=${MIRAGE_DIR:-/var/lib/mirage}
LOG="$V/events.jsonl"

if [[ $EUID -ne 0 ]]; then
  echo "seal.sh: run as root (needed to lift and restore the append-only attribute)" >&2
  exit 1
fi
if systemctl is-active --quiet mirage 2>/dev/null; then
  echo "seal.sh: the mirage service is running; stop it first: systemctl stop mirage" >&2
  exit 1
fi

pass_args=()
[[ -n ${MIRAGE_PASS:-} ]] && pass_args=(--passphrase-env MIRAGE_PASS)

restore() { chattr +a "$LOG" "$LOG.checkpoints" 2>/dev/null || true; }
trap restore EXIT

chattr -a "$LOG" "$LOG.checkpoints"
mirage archive seal --log "$LOG" --out-dir "$V/archive" --rotate "${pass_args[@]}"

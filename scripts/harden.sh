#!/usr/bin/env bash
# Restrictive permissions (umask 0077) + append-only (chattr +a) audit files
set -euo pipefail
umask 0077
V=/var/lib/mirage
mkdir -p "$V/archive" && chmod 700 "$V"
for f in events.jsonl events.jsonl.checkpoints; do
  touch "$V/$f"
  chattr +a "$V/$f"
done
lsattr "$V"

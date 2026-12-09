#!/usr/bin/env bash
# Prepare the evidence directory: owner-only permissions and append-only files.
# The daemon (running without CAP_LINUX_IMMUTABLE under systemd) can then only
# append to its evidence; only root with that capability can lift the flag.
#
# Usage: sudo ./scripts/harden.sh        (MIRAGE_DIR overrides /var/lib/mirage)
set -euo pipefail
umask 0077

V=${MIRAGE_DIR:-/var/lib/mirage}

if [[ $EUID -ne 0 ]]; then
  echo "harden.sh: run as root" >&2
  exit 1
fi

install -d -m 0700 "$V" "$V/archive"
for f in events.jsonl events.jsonl.checkpoints; do
  [[ -e "$V/$f" ]] || install -m 0600 /dev/null "$V/$f"
  chmod 0600 "$V/$f"
  if ! chattr +a "$V/$f" 2>/dev/null; then
    echo "warning: could not set append-only on $V/$f (file system without chattr support?)" >&2
  fi
done
lsattr "$V"/events.jsonl* 2>/dev/null || true
ls -l "$V"

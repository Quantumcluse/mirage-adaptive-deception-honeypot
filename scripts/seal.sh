#!/usr/bin/env bash
# Stop the Mirage daemon first, then run. Usage: export MIRAGE_PASS=... ; sudo -E ./seal.sh
set -euo pipefail
: "${MIRAGE_PASS:?export MIRAGE_PASS first}"
cd /var/lib/mirage
chattr -a events.jsonl events.jsonl.checkpoints
OUT="archive/mirage-$(date +%F-%H%M).tgz.enc"
tar czf - events.jsonl events.jsonl.checkpoints \
  | openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:MIRAGE_PASS -out "$OUT"
sha256sum archive/*.enc > archive/SHA256SUMS
: > events.jsonl; : > events.jsonl.checkpoints
chattr +a events.jsonl events.jsonl.checkpoints
echo "sealed -> $OUT"

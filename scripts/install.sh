#!/usr/bin/env bash
# Install Project Mirage on a Linux host. Every privileged step asks first.
# Nothing here enables the service, changes the firewall or creates keys.
#
# Usage: sudo ./scripts/install.sh [--yes]
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
YES=false
[[ ${1:-} == "--yes" ]] && YES=true

confirm() {
  $YES && return 0
  read -r -p "$1 [y/N] " a
  [[ $a == [yY] ]]
}

if [[ $EUID -ne 0 ]]; then
  echo "install.sh: run as root (sudo)" >&2
  exit 1
fi

echo "== Checking prerequisites"
missing=0
python3 - <<'PY' || missing=1
import sys
ok = sys.version_info >= (3, 10)
print(f"  python3 {sys.version.split()[0]}: {'ok' if ok else 'need >= 3.10'}")
sys.exit(0 if ok else 1)
PY
for tool in openssl tcpdump chattr; do
  if command -v "$tool" >/dev/null; then echo "  $tool: ok"; else echo "  $tool: MISSING"; missing=1; fi
done
if command -v iptables >/dev/null || command -v firewall-cmd >/dev/null; then
  echo "  firewall tooling: ok"
else
  echo "  iptables/firewall-cmd: MISSING (needed only for live enforcement)"
fi
if [[ $missing -ne 0 ]]; then
  echo "Install the missing packages first, e.g.:"
  echo "  Fedora/RHEL:   dnf install -y python3 python3-pip openssl tcpdump iptables-nft e2fsprogs"
  echo "  Debian/Ubuntu: apt install -y python3 python3-pip openssl tcpdump iptables e2fsprogs"
  exit 1
fi

if confirm "Install the mirage package system-wide with pip (into /usr/local)?"; then
  python3 -m pip install --root-user-action=ignore "$REPO" 2>/dev/null \
    || python3 -m pip install --break-system-packages "$REPO"
fi
command -v mirage >/dev/null || { echo "mirage command not found on PATH" >&2; exit 1; }

if confirm "Create /etc/mirage (0750) and install the example configuration if none exists?"; then
  install -d -m 0750 /etc/mirage
  if [[ ! -e /etc/mirage/mirage.conf ]]; then
    install -m 0640 "$REPO/config/mirage.conf.example" /etc/mirage/mirage.conf
    echo "  wrote /etc/mirage/mirage.conf (live = false)"
  else
    echo "  /etc/mirage/mirage.conf exists; left unchanged"
  fi
fi

if confirm "Prepare /var/lib/mirage (owner-only, append-only evidence files)?"; then
  "$REPO/scripts/harden.sh"
fi

if confirm "Install the systemd unit (it will NOT be enabled or started)?"; then
  install -m 0644 "$REPO/deploy/mirage.service" /etc/systemd/system/mirage.service
  systemctl daemon-reload
  echo "  installed /etc/systemd/system/mirage.service"
fi

cat <<'MSG'

Next steps (see docs/operations.md):
  1. sudo ./scripts/setup_pki.sh                # or the CSR workflow
  2. edit /etc/mirage/mirage.conf: add your admin IP to `safe`
  3. sudo mirage run --config /etc/mirage/mirage.conf     # dry-run, Ctrl+C to stop
  4. review decisions, then set live = true and: sudo systemctl enable --now mirage
  5. mirage health; sudo journalctl -u mirage
MSG

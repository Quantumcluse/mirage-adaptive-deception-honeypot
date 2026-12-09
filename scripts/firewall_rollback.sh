#!/usr/bin/env bash
# Remove every firewall rule Mirage may have left behind (for example after a
# SIGKILL or power loss). A clean `systemctl stop mirage` already does this.
#
# Shows what exists first and asks before changing anything.
# Usage: sudo ./scripts/firewall_rollback.sh
set -uo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "firewall_rollback.sh: run as root" >&2
  exit 1
fi
if systemctl is-active --quiet mirage 2>/dev/null; then
  echo "The mirage service is running. Stop it (it removes its own rules):"
  echo "  sudo systemctl stop mirage"
  exit 1
fi

found=0
for t in iptables ip6tables; do
  command -v "$t" >/dev/null || continue
  if "$t" -S MIRAGE >/dev/null 2>&1; then
    found=1
    echo "== $t chain MIRAGE:"
    "$t" -S MIRAGE
    "$t" -S INPUT | grep -- "-j MIRAGE" || true
  fi
done

if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  rules=$(firewall-cmd --list-rich-rules | grep -E '^rule family="ipv[46]" source address="[^"]+" drop$' || true)
  if [[ -n $rules ]]; then
    echo "== firewalld runtime rich rules that match Mirage's pattern:"
    echo "$rules"
    echo "(Mirage adds these with --timeout, so they also expire on their own."
    echo " Identical rules you created by hand cannot be told apart: review the list.)"
    found=1
  fi
fi

if [[ $found -eq 0 ]]; then
  echo "No Mirage firewall rules found. Nothing to do."
  exit 0
fi

read -r -p "Remove the rules listed above? [y/N] " a
[[ $a == [yY] ]] || { echo "aborted; nothing changed"; exit 1; }

for t in iptables ip6tables; do
  command -v "$t" >/dev/null || continue
  "$t" -S MIRAGE >/dev/null 2>&1 || continue
  while "$t" -D INPUT -j MIRAGE 2>/dev/null; do :; done
  "$t" -F MIRAGE && "$t" -X MIRAGE && echo "removed $t chain MIRAGE"
done
if [[ -n ${rules:-} ]]; then
  while IFS= read -r r; do
    firewall-cmd --remove-rich-rule="$r" >/dev/null && echo "removed: $r"
  done <<< "$rules"
fi

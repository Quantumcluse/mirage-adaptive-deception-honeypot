#!/usr/bin/env bash
# Controlled attack simulation for an ISOLATED LAB that you own.
#
# Run it from a separate test machine against a Mirage host on a host-only or
# otherwise isolated network. It refuses public addresses.
#
# Usage: ./scripts/demo_attack.sh <mirage-host-ip> recon|brute|synthetic
#   recon      nmap SYN sweep + service detection (needs nmap, root for -sS)
#   brute      hydra against the FTP decoy with a small synthetic wordlist
#   synthetic  Mirage's own built-in client (no third-party tools)
set -euo pipefail

T=${1:?usage: $0 <mirage-host-ip> recon|brute|synthetic}
MODE=${2:?mode: recon|brute|synthetic}

python3 - "$T" <<'PY'
import ipaddress, sys
addr = ipaddress.ip_address(sys.argv[1])
if not (addr.is_loopback or (addr.is_private and not addr.is_link_local)):
    sys.exit(f"refusing: {addr} is not a loopback or private lab address")
PY

echo "Target $T ($MODE). Only continue if you own this host and network."
read -r -p "Continue? [y/N] " a
[[ $a == [yY] ]] || exit 1

WORDLIST=$(mktemp)
trap 'rm -f "$WORDLIST"' EXIT
# Synthetic, well-known weak passwords only; never use real credentials.
printf '%s\n' 123456 password admin letmein qwerty 111111 welcome root toor abc123 > "$WORDLIST"

case $MODE in
  recon)
    nmap -sS -p 1-1000 "$T"
    nmap -sV -p 2121,2222,2323,8080 "$T"
    ;;
  brute)
    hydra -l admin -P "$WORDLIST" -s 2121 -t 4 "ftp://$T"
    ;;
  synthetic)
    mirage lab-traffic "$T" --i-own-this-lab
    ;;
  *)
    echo "unknown mode $MODE" >&2; exit 2 ;;
esac

echo "--- post-block check ---"
curl -m 3 -s -o /dev/null -w '%{http_code}\n' "http://$T:8080/" || echo "no response (dropped)"

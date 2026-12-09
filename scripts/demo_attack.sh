#!/usr/bin/env bash
# Run from a separate test machine, ONLY against a Mirage host you own on an isolated network.
# Usage: ./demo_attack.sh <defender-ip> recon|brute
T=${1:?usage: $0 <defender-ip> recon|brute}
MODE=${2:?mode: recon|brute}
printf '%s\n' 123456 password admin letmein qwerty 111111 iloveyou welcome root toor abc123 dragon > /tmp/mirage_pw.txt
if [[ $MODE == recon ]]; then
  nmap -sS -p 1-1000 "$T"
  nmap -sV -p 2121,2222,2323,8080 "$T"
else
  hydra -l admin -P /tmp/mirage_pw.txt -s 2121 -t 4 "ftp://$T"
fi
echo "--- post-block check ---"
curl -m 3 -s -o /dev/null -w '%{http_code}\n' "http://$T:8080/" || echo "no response (dropped)"

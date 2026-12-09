#!/usr/bin/env bash
# Single-host PKI bootstrap for Project Mirage.
#
# Creates a passphrase-protected root CA and issues the checkpoint-signing
# key and certificate. For production, keep the CA on a separate (ideally
# offline) machine and use the CSR workflow instead:
#   sensor$  mirage pki request --name <sensor>
#   ca$      mirage pki sign --ca-dir <ca> --csr signing.csr --out signing.crt --name <sensor>
#   sensor$  mirage pki install --cert signing.crt --ca-cert ca.crt --crl crl.pem
#
# Usage: sudo ./scripts/setup_pki.sh [sensor-name]
#   MIRAGE_CA_DIR   (default /root/mirage-ca)
#   MIRAGE_PKI_DIR  (default /etc/mirage/pki)
set -euo pipefail

CA_DIR=${MIRAGE_CA_DIR:-/root/mirage-ca}
PKI_DIR=${MIRAGE_PKI_DIR:-/etc/mirage/pki}
NAME=${1:-$(hostname -s)}

if [[ $EUID -ne 0 ]]; then
  echo "setup_pki.sh: run as root (the signing key must be root-owned)" >&2
  exit 1
fi
command -v mirage >/dev/null || { echo "setup_pki.sh: install Mirage first (pip install .)" >&2; exit 1; }

echo "This creates:"
echo "  - a root CA in        $CA_DIR  (you will choose a passphrase)"
echo "  - a signing key/cert  $PKI_DIR  for sensor '$NAME'"
read -r -p "Continue? [y/N] " answer
[[ $answer == [yY] ]] || { echo "aborted"; exit 1; }

umask 077
mirage pki init-ca --ca-dir "$CA_DIR"
mirage pki issue --ca-dir "$CA_DIR" --pki-dir "$PKI_DIR" --name "$NAME"
mirage pki check --pki-dir "$PKI_DIR"

cat <<MSG

Done. Next steps:
  * Move $CA_DIR off this host (it is only needed to issue, rotate or revoke).
  * Give verifiers $PKI_DIR/ca.crt, $PKI_DIR/crl.pem and $PKI_DIR/certs/.
  * Refresh the CRL before it expires: mirage pki crl --ca-dir <ca> --publish-to $PKI_DIR
MSG

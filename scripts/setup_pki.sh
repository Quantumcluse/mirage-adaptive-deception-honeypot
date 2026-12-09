#!/usr/bin/env bash
# Local PKI: Root CA -> mirage-vault signing certificate
set -euo pipefail
umask 0077
D=/opt/mirage/pki
mkdir -p "$D" && cd "$D"
openssl genrsa -out ca.key 4096
openssl req -x509 -new -key ca.key -sha256 -days 365 \
  -subj "/O=Project Mirage/CN=Mirage Root CA" -out ca.crt
openssl genrsa -out mirage.key 2048
openssl req -new -key mirage.key -subj "/O=Project Mirage/CN=mirage-vault" -out mirage.csr
openssl x509 -req -in mirage.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -sha256 -days 180 -out mirage.crt
openssl x509 -in mirage.crt -pubkey -noout > mirage.pub
openssl verify -CAfile ca.crt mirage.crt

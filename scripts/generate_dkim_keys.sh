#!/usr/bin/env bash
set -euo pipefail

# Usage: ./scripts/generate_dkim_keys.sh [selector] [output-directory]
SELECTOR="${1:-mail}"
OUT_DIR="${2:-dkim-keys}"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

openssl genrsa -out "$OUT_DIR/${SELECTOR}.private" 2048
openssl rsa -in "$OUT_DIR/${SELECTOR}.private" -pubout -outform PEM -out "$OUT_DIR/${SELECTOR}.public.pem"

# Extract the public key body for a DNS TXT record (remove PEM markers/newlines).
PUB=$(awk 'NR>1 && !/-----END PUBLIC KEY-----/ {printf "%s",$0}' "$OUT_DIR/${SELECTOR}.public.pem")
printf 'selector=%s\n' "$SELECTOR"
printf 'DNS name: %s._domainkey.<YOUR-DOMAIN>\n' "$SELECTOR"
printf 'TXT value: v=DKIM1; k=rsa; p=%s\n' "$PUB"
printf '\nPrivate key: %s/%s.private (KEEP SECRET; never commit this file)\n' "$OUT_DIR" "$SELECTOR"
printf 'Public PEM: %s/%s.public.pem\n' "$OUT_DIR" "$SELECTOR"

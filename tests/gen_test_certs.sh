#!/usr/bin/env bash
# Generates the mock-upstream TLS material used by tests/run_e2e.js.
#
# Output (tests/tmp):
#   mock-ca.pem / mock-ca.key   self-signed test CA
#   mock-leaf.pem / mock-leaf.key  CN=gh.example.com leaf (SAN: gh.example.com, localhost, 127.0.0.1)
#
# Uses the openssl shipped with Git for Windows when it is available.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TMP_DIR="$SCRIPT_DIR/tmp"
mkdir -p "$TMP_DIR"

OPENSSL=""
for candidate in "/c/Program Files/Git/usr/bin/openssl.exe" "/c/Program Files/Git/mingw64/bin/openssl.exe" "/usr/bin/openssl"; do
  if [ -x "$candidate" ]; then
    OPENSSL="$candidate"
    break
  fi
done
if [ -z "$OPENSSL" ]; then
  if command -v openssl >/dev/null 2>&1; then
    OPENSSL="$(command -v openssl)"
  fi
fi
if [ -z "$OPENSSL" ]; then
  echo "gen_test_certs.sh: openssl not found (install Git for Windows or put openssl on PATH)" >&2
  exit 1
fi

CA_KEY="$TMP_DIR/mock-ca.key"
CA_PEM="$TMP_DIR/mock-ca.pem"
LEAF_KEY="$TMP_DIR/mock-leaf.key"
LEAF_CSR="$TMP_DIR/mock-leaf.csr"
LEAF_PEM="$TMP_DIR/mock-leaf.pem"
EXT_FILE="$TMP_DIR/mock-leaf.ext"

cat > "$EXT_FILE" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:gh.example.com,DNS:localhost,IP:127.0.0.1
EOF

"$OPENSSL" req -x509 -newkey rsa:2048 -sha256 -nodes -keyout "$CA_KEY" -out "$CA_PEM" -days 3650 -subj "/CN=gh_proxy mock CA" >/dev/null 2>&1
"$OPENSSL" req -newkey rsa:2048 -sha256 -nodes -keyout "$LEAF_KEY" -out "$LEAF_CSR" -subj "/CN=gh.example.com" >/dev/null 2>&1
"$OPENSSL" x509 -req -in "$LEAF_CSR" -CA "$CA_PEM" -CAkey "$CA_KEY" -CAcreateserial -out "$LEAF_PEM" -days 3650 -sha256 -extfile "$EXT_FILE" >/dev/null 2>&1
rm -f "$LEAF_CSR"

echo "mock TLS certificates written to $TMP_DIR"
echo "  ca:   $CA_PEM"
echo "  leaf: $LEAF_PEM"
echo "  key:  $LEAF_KEY"

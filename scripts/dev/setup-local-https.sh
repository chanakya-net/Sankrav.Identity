#!/usr/bin/env bash
set -euo pipefail
umask 077

# Generate a name-constrained, short-lived local development CA and server certificate for
# https://accounts.sankrav.test. Name constraints limit the CA strictly to .sankrav.test,
# localhost, and 127.0.0.1 so it cannot issue valid certificates for any public website.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CERT_DIR="${REPO_ROOT}/.local-certs"
mkdir -p "${CERT_DIR}"
chmod 700 "${CERT_DIR}"

CA_KEY="${CERT_DIR}/sankrav-local-ca-key.pem"
CA_CERT="${CERT_DIR}/sankrav-local-ca.pem"
CA_CONF="${CERT_DIR}/sankrav-local-ca.cnf"
LEAF_KEY="${CERT_DIR}/accounts.sankrav.test-key.pem"
LEAF_CSR="${CERT_DIR}/accounts.sankrav.test.csr"
LEAF_CERT="${CERT_DIR}/accounts.sankrav.test.pem"
EXT_FILE="${CERT_DIR}/accounts.sankrav.test.ext"

if [[ -e "$CA_KEY" || -e "$CA_CERT" ]]; then
  if [[ ! -s "$CA_KEY" || ! -s "$CA_CERT" ]] || ! openssl x509 -checkend 86400 -noout -in "$CA_CERT"; then
    echo "Existing CA is incomplete or expiring. Back up and rotate it deliberately." >&2
    exit 1
  fi
else
cat > "${CA_CONF}" <<'EOF'
[req]
distinguished_name = req_distinguished_name
x509_extensions = v3_ca
prompt = no

[req_distinguished_name]
CN = Sankrav Identity Local Dev CA (Constrained)
O = Sankrav Local Dev

[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, permitted;DNS:sankrav.test, permitted;DNS:localhost, permitted;IP:127.0.0.1/255.255.255.255
EOF

openssl req -x509 -new -nodes -newkey rsa:2048 \
  -keyout "${CA_KEY}" \
  -out "${CA_CERT}" \
  -sha256 -days 90 \
  -config "${CA_CONF}"

fi

cat > "${EXT_FILE}" <<'EOF'
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = accounts.sankrav.test
DNS.2 = localhost
IP.1 = 127.0.0.1
EOF

openssl req -new -nodes -newkey rsa:2048 \
  -keyout "${LEAF_KEY}" \
  -out "${LEAF_CSR}" \
  -subj "/CN=accounts.sankrav.test/O=Sankrav Local Dev"

openssl x509 -req -in "${LEAF_CSR}" \
  -CA "${CA_CERT}" -CAkey "${CA_KEY}" -CAcreateserial \
  -out "${LEAF_CERT}" -days 30 -sha256 \
  -extfile "${EXT_FILE}"

rm -f "${LEAF_CSR}" "${EXT_FILE}" "${CA_CONF}"
chmod 600 "${CA_KEY}" "${LEAF_KEY}"

echo "Constrained local HTTPS certificates generated under ${CERT_DIR} (CA 90d, leaf 30d):"
echo "  CA cert:     ${CA_CERT} (permitted: .sankrav.test, localhost, 127.0.0.1)"
echo "  Server cert: ${LEAF_CERT}"

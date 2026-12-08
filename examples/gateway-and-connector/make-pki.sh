#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Makes a throwaway PKI in ./pki for this example, with openssl: a CA,
# the gateway's server certificate for gateway.test, and the connector's
# X.509-SVID for spiffe://example.org/hello. Valid for one day. In
# production the connector's SVID comes from SPIRE, Vault, cert-manager
# or `tunnelward enrol` (manual chapter 4).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p pki
openssl ecparam -name prime256v1 -genkey -noout -out pki/ca.key 2>/dev/null
openssl req -new -x509 -key pki/ca.key -subj /CN=example-ca -days 1 \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -out pki/ca.crt 2>/dev/null

leaf() { # name subjectAltName extendedKeyUsage
  openssl ecparam -name prime256v1 -genkey -noout -out "pki/$1.ec" 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in "pki/$1.ec" -out "pki/$1.key"
  rm "pki/$1.ec"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
    "$3" "$2" >"pki/$1.ext"
  openssl req -new -key "pki/$1.key" -subj "/CN=$1" -out "pki/$1.csr" 2>/dev/null
  openssl x509 -req -in "pki/$1.csr" -CA pki/ca.crt -CAkey pki/ca.key -CAcreateserial \
    -days 1 -extfile "pki/$1.ext" -out "pki/$1.crt" 2>/dev/null
  rm "pki/$1.csr" "pki/$1.ext"
}
leaf gateway DNS:gateway.test serverAuth
leaf connector URI:spiffe://example.org/hello clientAuth
echo "make-pki: ./pki holds a CA, the gateway's certificate and the connector's SVID"

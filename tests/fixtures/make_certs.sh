#!/bin/sh
# Regenerate the test certificates. Test-only keys: never use them elsewhere.
#   pixi run sh tests/fixtures/make_certs.sh
# ca.pem signs server.pem (localhost, 127.0.0.1, ::1), client.pem and
# expired.pem (localhost, ended in 2021).
set -eu
cd "$(dirname "$0")"
new_key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"; }
sign() { # name subject extensions [validity]
  new_key "$1"
  openssl req -new -key "$1.key" -out "$1.csr" -subj "/CN=$2"
  printf "basicConstraints=CA:FALSE\n$3\n" > "$1.ext"
  shift_args="${4:--days 36500}"
  # shellcheck disable=SC2086
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out "$1.pem" -extfile "$1.ext" $shift_args
  rm -f "$1.csr" "$1.ext"
}
new_key ca
openssl req -x509 -key ca.key -out ca.pem -days 36500 -subj "/CN=tls.mojo test CA"
names="subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1"
sign server localhost "$names\nextendedKeyUsage=serverAuth"
sign client "test client" "extendedKeyUsage=clientAuth"
sign expired localhost "$names\nextendedKeyUsage=serverAuth" \
  "-not_before 20200101000000Z -not_after 20210101000000Z"
openssl pkey -in server.key -aes256 -passout pass:secret -out encrypted.key
rm -f ca.key ca.srl

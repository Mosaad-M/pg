#!/bin/bash
# Throwaway CA and a localhost server certificate for the SSL tests, in .pgcerts/
# (git-ignored; never commit them). Does nothing if they exist.
set -e
cd "$(dirname "${BASH_SOURCE[0]}")"
D=.pgcerts
[ -f "$D/server.pem" ] && exit 0
mkdir -p "$D"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$D/ca.key" -out "$D/ca.pem" -days 30 -subj "/CN=pg test ca" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$D/server.key" -out "$D/server.csr" -subj "/CN=localhost" 2>/dev/null
printf "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" > "$D/ext.cnf"
openssl x509 -req -in "$D/server.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" -CAcreateserial -out "$D/server.pem" -days 30 -extfile "$D/ext.cnf" 2>/dev/null
chmod 600 "$D/server.key"

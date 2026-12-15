#!/usr/bin/env bash
# Generates a throwaway CA, a server cert (127.0.0.1 / localhost) and a client cert for local mTLS dry runs.
set -euo pipefail
out="${1:-./certs}"
mkdir -p "$out" && cd "$out"

openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Fake KATA CA" -keyout ca.key -out ca.pem 2>/dev/null

openssl req -newkey rsa:2048 -nodes -subj "/CN=fake-kata-central-node" -keyout server.key -out server.csr 2>/dev/null
printf "subjectAltName=IP:127.0.0.1,DNS:localhost\n" > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile server.ext -out server.pem 2>/dev/null

openssl req -newkey rsa:2048 -nodes -subj "/CN=kata-probe-client" -keyout client.key -out client.csr 2>/dev/null
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -out client.pem 2>/dev/null

rm -f *.csr *.ext *.srl
echo "Created in $(pwd): ca.pem server.pem server.key client.pem client.key"

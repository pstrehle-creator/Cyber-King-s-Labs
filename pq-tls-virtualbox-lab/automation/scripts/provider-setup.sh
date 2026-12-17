#!/usr/bin/env bash
# Key provider VM: create an ML-DSA-65 lab CA, issue a server certificate,
# publish the CA cert to the shared folder, and run a TLS 1.3 server that
# only accepts post-quantum (ML-KEM-768) or hybrid (X25519+ML-KEM-768) key exchange.
set -euo pipefail
PKI=/etc/pq-lab
SHARED=${SHARED:-/vagrant/shared}
HOST_IP=${HOST_IP:-192.168.56.10}
mkdir -p "$PKI" "$SHARED"
cd "$PKI"

if [ ! -f ca.crt ]; then
  openssl req -x509 -new -newkey ML-DSA-65 -nodes -keyout ca.key -out ca.crt \
    -days 365 -subj "/CN=PQ Lab Root CA"
  openssl req -new -newkey ML-DSA-65 -nodes -keyout server.key -out server.csr \
    -subj "/CN=pq-provider"
  printf "subjectAltName=DNS:pq-provider,IP:%s\nextendedKeyUsage=serverAuth\n" "$HOST_IP" > san.ext
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 90 -extfile san.ext
  chmod 600 ca.key server.key
fi
cp ca.crt "$SHARED/ca.crt"
openssl x509 -in server.crt -noout -subject -issuer -ext subjectAltName
openssl x509 -in server.crt -noout -text | grep -m1 "Signature Algorithm"

CMD="/usr/bin/openssl s_server -accept 4433 -tls1_3 -cert $PKI/server.crt -key $PKI/server.key -groups X25519MLKEM768:MLKEM768 -www"
if [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/pq-tls.service <<UNIT
[Unit]
Description=Post-quantum TLS 1.3 test server (ML-KEM / ML-DSA)
After=network-online.target
[Service]
ExecStart=$CMD
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now pq-tls.service
  systemctl restart pq-tls.service
else
  nohup $CMD >/var/log/pq-tls.log 2>&1 &   # no systemd (e.g. a container)
fi
echo "pq-provider listening on 4433"

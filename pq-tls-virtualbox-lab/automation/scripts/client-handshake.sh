#!/usr/bin/env bash
# Client VM: connect to pq-provider, prove the post-quantum handshake, and
# save the evidence (transcript + packet capture) to the shared folder.
set -uo pipefail
SHARED=${SHARED:-/vagrant/shared}
SERVER=${SERVER:-pq-provider}
OUT=${OUT:-/vagrant/evidence}
IFACE=${IFACE:-any}
mkdir -p "$OUT"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
LOG="$OUT/handshake-$STAMP.txt"
PCAP="$OUT/handshake-$STAMP.pcap"

for i in $(seq 1 30); do [ -f "$SHARED/ca.crt" ] && break; sleep 2; done

tcpdump -i "$IFACE" -w "$PCAP" "tcp port 4433" >/dev/null 2>&1 & TD=$!
sleep 1
{
  echo "# PQ TLS handshake evidence  $(date -u)  client=$(hostname)  server=$SERVER"
  openssl version
  echo
  echo "## 1. Pure post-quantum key exchange (ML-KEM-768), cert chain verified"
  echo Q | openssl s_client -connect "$SERVER:4433" -servername "$SERVER" \
      -groups MLKEM768 -CAfile "$SHARED/ca.crt" -verify_return_error 2>&1 \
    | grep -E "Negotiated TLS1.3 group|Peer signature type|Protocol|Cipher is|Verification|Verify return"
  echo
  echo "## 2. Hybrid key exchange (X25519MLKEM768, what browsers use)"
  echo Q | openssl s_client -connect "$SERVER:4433" -servername "$SERVER" \
      -groups X25519MLKEM768 -CAfile "$SHARED/ca.crt" -verify_return_error 2>&1 \
    | grep -E "Negotiated TLS1.3 group|Verification"
  echo
  echo "## 3. Negative test: classical-only client (X25519) must be refused"
  NEG=$(echo Q | openssl s_client -connect "$SERVER:4433" -groups X25519 -CAfile "$SHARED/ca.crt" 2>&1)
  if echo "$NEG" | grep -q "handshake failure"; then
    echo "$NEG" | grep -m1 "handshake failure"
    echo "PASS: server refused classical-only key exchange"
  else
    echo "UNEXPECTED: classical handshake succeeded"
  fi
} | tee "$LOG"
sleep 1; kill $TD 2>/dev/null; wait $TD 2>/dev/null
echo "Saved $LOG and $PCAP"

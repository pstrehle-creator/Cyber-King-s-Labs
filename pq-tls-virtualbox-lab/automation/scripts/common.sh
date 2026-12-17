#!/usr/bin/env bash
# Runs on both VMs: install OpenSSL and capture tools, add hosts entries.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssl tcpdump ca-certificates >/dev/null
grep -q pq-provider /etc/hosts || cat >> /etc/hosts <<'H'
192.168.56.10 pq-provider
192.168.56.11 pq-client
H
openssl version
openssl list -kem-algorithms | grep -qi ML-KEM-768 || { echo "OpenSSL has no ML-KEM; need OpenSSL 3.5+"; exit 1; }

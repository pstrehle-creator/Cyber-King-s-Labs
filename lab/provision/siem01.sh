#!/usr/bin/env bash
# siem01 — Wazuh all-in-one (indexer + manager + dashboard)
# Dashboard: https://10.10.10.40  (creds written to /vagrant/wazuh-creds.txt)
set -euo pipefail
LAB_NET="${1:-10.10.10}"
WAZUH_VER="4.9"

if systemctl is-active --quiet wazuh-manager; then
  echo "[siem01] Wazuh already installed — skipping."; exit 0
fi

apt-get update -y && apt-get install -y curl tar
cd /tmp
curl -sO "https://packages.wazuh.com/${WAZUH_VER}/wazuh-install.sh"
bash wazuh-install.sh -a -i | tee /tmp/wazuh-install.log

# Save the generated admin password where the host can read it.
tar -O -xf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt \
  | grep -A1 "'admin'" > /vagrant/wazuh-creds.txt || true

echo "${LAB_NET}.20 dc01 dc01.grayskull.lab" >> /etc/hosts
echo "[siem01] Done. Dashboard -> https://${LAB_NET}.40"

#!/usr/bin/env bash
# Enroll a Linux target with the Wazuh manager on siem01.
set -euo pipefail
LAB_NET="${1:-10.10.10}"; NAME="${2:-$(hostname)}"
command -v /var/ossec/bin/wazuh-control >/dev/null 2>&1 && { echo "agent present"; exit 0; }

curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list
apt-get update -y
WAZUH_MANAGER="${LAB_NET}.40" WAZUH_AGENT_NAME="${NAME}" apt-get install -y wazuh-agent
systemctl daemon-reload && systemctl enable --now wazuh-agent

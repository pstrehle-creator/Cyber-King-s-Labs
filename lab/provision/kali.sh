#!/usr/bin/env bash
# kali — attacker workstation. Adds lab hostnames and pulls the scenario files.
set -euo pipefail
LAB_NET="${1:-10.10.10}"
grep -q grayskull.lab /etc/hosts || cat >> /etc/hosts <<HOSTS
${LAB_NET}.20 dc01 dc01.grayskull.lab grayskull.lab
${LAB_NET}.21 ws01 ws01.grayskull.lab
${LAB_NET}.30 web01
${LAB_NET}.40 siem01
HOSTS
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y nmap gobuster seclists python3-impacket python3-yaml wireshark-common
ln -sfn /opt/scenarios /home/vagrant/scenarios
ln -sfn /opt/grader /home/vagrant/grader
echo "[kali] Ready. Scenarios in ~/scenarios"

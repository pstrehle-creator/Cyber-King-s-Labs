#!/usr/bin/env bash
# Cut the NAT (internet) adapter on every lab VM after provisioning.
# The VMs keep talking to each other on the host-only 10.10.10.0/24 network.
#   ./isolate.sh        -> disconnect NAT
#   ./isolate.sh undo   -> reconnect NAT (for updates / re-provisioning)
set -euo pipefail
STATE=$([[ "${1:-}" == "undo" ]] && echo on || echo off)
for vm in $(VBoxManage list runningvms | grep -o '"grayskull-[^"]*"' | tr -d '"'); do
  VBoxManage controlvm "$vm" setlinkstate1 "$STATE" && echo "$vm: NAT link $STATE"
done

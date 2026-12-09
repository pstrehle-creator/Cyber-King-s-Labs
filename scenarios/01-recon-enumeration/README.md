# 01 — Recon & Enumeration
**Exams:** PenTest+ PT0-003 D2 · CySA+ CS0-003 D1  **Needs:** `full` or `ad` profile  **Time:** ~30 min

## Scenario
You've been given an internal foothold (kali, `10.10.10.10`) for an assumed-breach test of
**grayskull.lab**. Rules of engagement: `10.10.10.0/24`, excluding `10.10.10.1` (the hypervisor host).

## Objectives
1. Find the live hosts and give each one a role (DC, workstation, web, SIEM).
2. Fingerprint services and versions on every host.
3. Identify the AD domain from the network alone, without credentials.

## Hints (open only if you're stuck)
<details><summary>Hint 1</summary>A ping sweep is the fast way to start (<code>nmap -sn</code>). Windows firewalls drop ICMP, so also try <code>-Pn</code> against the likely ranges.</details>
<details><summary>Hint 2</summary>Ports 53 + 88 + 389 + 445 on one host is the classic domain-controller fingerprint.</details>
<details><summary>Hint 3</summary>NSE scripts such as <code>smb-os-discovery</code> and <code>ldap-rootdse</code> leak domain names.</details>

## Grade it
```bash
python3 ~/grader/grade.py run 01
```

## PBQ skill this builds
Exam PBQs often show you nmap output and ask you to match hosts to roles, or to pick the right
scan switch. After this lab, read 5 nmap outputs and name each host's role in under a minute.

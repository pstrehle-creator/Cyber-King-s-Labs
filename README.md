# Cyber-King-s-Labs
My name is Perry. This is my gathering space for junior cybersecurity experts trying to up their skills



What I am trying to accomplish with this repository is to share my knowledge as I continue to advance my skills as a cybersecurity expert. The threat landscape requires us to be ever adaptive and that requires us to always be refining our knowledge. This is not intended to replace comprehensive cybersecurity resources like TryHackMe or Hack the Box. It simply exists to share what I am cooking up in my home setup, and I hope it inspires you to fire up your own devices and dig into the kind of tasks employers want to see you have experience with on your resume. 

P.S. I do not actually proclaim to be the King of Cyber. It started as a nickname to make fun of me and I decided to own it. Feel free to contact me if you have issues (both "Cyber King" related and not)

---

# 🏰 Grayskull Lab — a CySA+ / PenTest+ PBQ Practice Range

A reproducible, five-machine home lab built with **VirtualBox + Vagrant**, designed around the
**performance-based questions (PBQs)** on CompTIA **CySA+ (CS0-003)** and **PenTest+ (PT0-003)**.
Every scenario gets attacked from the red side *and* investigated from the blue side, and each one
ends with an **auto-graded** set of questions.

```mermaid
flowchart LR
  subgraph HostOnly["Host-only network 10.10.10.0/24 (isolated)"]
    kali["🐉 kali<br/>10.10.10.10<br/>attacker"]
    dc01["🏰 dc01<br/>10.10.10.20<br/>Win Server 2022 DC<br/>grayskull.lab"]
    ws01["💻 ws01<br/>10.10.10.21<br/>Windows 10"]
    web01["🌐 web01<br/>10.10.10.30<br/>DVWA · Juice Shop"]
    siem01["🛡️ siem01<br/>10.10.10.40<br/>Wazuh SIEM"]
  end
  kali -->|attacks| dc01 & ws01 & web01
  dc01 & ws01 & web01 -.->|agents + Sysmon| siem01
  ws01 --- dc01
```

## Scenarios

| # | Scenario | Red / Blue | CySA+ | PenTest+ | Needs VMs? |
|---|---|---|---|---|---|
| 01 | [Recon & Enumeration](scenarios/01-recon-enumeration) | 🔴 | D1 | D2 | ✅ |
| 02 | [Vuln Scan Triage & Prioritization](scenarios/02-vuln-prioritization) | 🔵 | D2 | D3 | ❌ static |
| 03 | [Incident Analysis: Password Spray](scenarios/03-password-spray) | 🔵 (🔴 replay) | D1 · D3 | D4 | ❌ static |
| 04 | [Kerberoasting: Attack It, Then Catch It](scenarios/04-kerberoasting) | 🔴 + 🔵 | D1 · D2 | D4 | Red: ✅ |
| 05 | [Web Logs: Enumeration → SQLi](scenarios/05-web-attack-logs) | 🔵 (🔴 replay) | D1 · D2 | D4 | ❌ static |

Scenarios 02, 03 and 05 work **without any VMs**: clone the repo and start practicing.

## Quick start

```bash
git clone https://github.com/pstrehle-creator/Cyber-King-s-Labs.git
cd Cyber-King-s-Labs

# Try a static scenario right now (Python 3 + PyYAML)
pip install pyyaml
python3 grader/grade.py list
python3 grader/grade.py run 02

# Build the full range (~20 GB RAM, ~120 GB disk, 60–90 min first build)
cd lab
vagrant up                      # or: LAB_PROFILE=web vagrant up   (profiles: full | web | ad | blue)
./scripts/isolate.sh            # cut internet access once provisioning is done
```

Full instructions: **[docs/setup.md](docs/setup.md)** · Design notes: **[docs/architecture.md](docs/architecture.md)**

## ⚠️ Safety
This lab contains **deliberately vulnerable** systems and weak credentials. Keep it on the
host-only network, never bridge it to your LAN or expose it to the internet, and only use the
techniques here against systems you own or are authorized to test.

# Architecture & Design Decisions

## Goals
1. **PBQ-shaped practice.** Every scenario ends in concrete, gradeable answers (an IP, an event ID, a fix order), the way exam PBQs do.
2. **Red and blue on the same events.** You run the attack, then find it in the SIEM. CySA+ and PenTest+ test both sides of the same events.
3. **Reproducible.** `vagrant up` rebuilds everything from code. Anyone can clone and run it.
4. **Safe by default.** Vulnerable systems live only on a host-only network, with NAT cut after provisioning.

## Network
| Host | IP | OS | Role | Telemetry |
|---|---|---|---|---|
| kali | 10.10.10.10 | Kali Rolling | attacker | — |
| dc01 | 10.10.10.20 | Windows Server 2022 | AD DS + DNS, `grayskull.lab` | Wazuh agent, Sysmon, advanced audit policy |
| ws01 | 10.10.10.21 | Windows 10 | domain workstation | Wazuh agent, Sysmon |
| web01 | 10.10.10.30 | Ubuntu 22.04 | DVWA, Juice Shop (Docker) behind nginx | Wazuh agent, auditd, nginx logs |
| siem01 | 10.10.10.40 | Ubuntu 22.04 | Wazuh all-in-one | — |
| (attacker in evidence) | 10.10.10.66 | — | the "real" threat actor in the static scenarios | — |

## Deliberate weaknesses (scenario map)
| Weakness | Where | Scenario |
|---|---|---|
| Users sharing a seasonal password | dc01 | 03 |
| SPN on a user account with a weak password | dc01 (`svc_sql`) | 04 |
| Kerberos pre-auth disabled | dc01 | 04 |
| SQL injection / XSS / etc. | web01 (DVWA, Juice Shop) | 05 |
| Weak local user password | web01 | planned: Linux privesc |

## Grader
- `scenarios/*/questions.yaml` holds the prompts and **salted SHA-256** hashes of the accepted answers, so the public repo has no spoilers.
- Answers are normalized (case, whitespace, list order) before hashing, so `SYSVOL, IT$` and `it$,sysvol` both pass.
- Authors edit plaintext keys in `instructor/` (gitignored) and run `python3 grader/build.py`.
- Wrong answers report which **exam domain** to review.

## Roadmap
- [ ] 06 Linux privilege escalation on web01 (sudo / SUID misconfig) + auditd detection
- [ ] 07 Packet capture analysis (Wireshark PBQ: identify C2 beaconing)
- [ ] 08 Pentest report writing: turn scenarios 01–05 into a findings report (PenTest+ D1)
- [ ] 09 Firewall rule / ACL PBQ (CySA+)
- [ ] Wazuh custom rules + dashboards exported as code
- [ ] GitHub Actions: lint the scripts and validate every questions.yaml

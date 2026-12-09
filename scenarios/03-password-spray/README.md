# 03 — Incident Analysis: Password Spray
**Exams:** CySA+ CS0-003 D1/D3 · PenTest+ PT0-003 D4  **Needs:** nothing (static) · optional live replay  **Time:** ~25 min

## Scenario
At 02:20 Wazuh raised rule 60204 (*multiple Windows logon failures*) on dc01.
You're on call. Scope it: who, from where, what worked, and what happened next.

## Evidence
- `evidence/dc01-security.csv`: Security log export (events 4624, 4625, 5140)

## Cheat sheet
| Event | Meaning | | Status / SubStatus | Meaning |
|---|---|---|---|---|
| 4624 | Successful logon | | 0xC000006A | Wrong password |
| 4625 | Failed logon | | 0xC0000064 | User doesn't exist |
| 5140 | Network share accessed | | 0xC0000234 | Account locked out |

## Grade it
```bash
python3 grader/grade.py run 03
```

## Live extension (full lab)
Replay the attack from kali against dc01 with a sprayer (for example `nxc smb` / `crackmapexec`)
using the passwords from the "Welcome + year" pattern. Then hunt for it in the Wazuh
dashboard at https://10.10.10.40 and compare what you find with the CSV.

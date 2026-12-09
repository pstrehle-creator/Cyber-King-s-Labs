# 04 — Kerberoasting: Attack It, Then Catch It
**Exams:** PenTest+ PT0-003 D4 · CySA+ CS0-003 D1/D2  **Needs:** `ad` or `full` profile (red) · static (blue)  **Time:** ~45 min

## Scenario
Using the account compromised in scenario 03, escalate inside **grayskull.lab** by attacking
service accounts. Then switch hats and find your own activity in the logs.

## RED objectives (live lab only)
1. With domain-user credentials, enumerate accounts that have an SPN.
2. Request a service ticket for that account and extract the crackable hash.
3. Crack it **offline** using only `evidence/wordlist.txt`.
4. Find any account that doesn't require Kerberos pre-authentication.

<details><summary>Hint: tooling</summary>Impacket's <code>GetUserSPNs.py</code> and <code>GetNPUsers.py</code> are installed on kali. hashcat or john does the cracking.</details>

## BLUE objectives (static evidence)
- `evidence/dc01-4769.csv`: Kerberos service ticket requests from the DC.
Find the anomalous request. Pay attention to the encryption type: modern domains use AES (`0x12`).

## Grade it
```bash
python3 ~/grader/grade.py run 04
```

## Why it matters
Kerberoasting needs **no** special privileges, only a domain account. That's why the defense
is password hygiene and encryption policy on service accounts, not network controls.

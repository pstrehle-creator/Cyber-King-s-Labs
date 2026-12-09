# 02 — Vulnerability Scan Triage & Prioritization
**Exams:** CySA+ CS0-003 D2 · PenTest+ PT0-003 D3  **Needs:** nothing (static evidence)  **Time:** ~20 min

## Scenario
Last night's authenticated scan returned 8 findings. The CISO wants the fix order by 9 AM.
Change windows are limited, so you can patch **two** systems this week.

## Evidence
- `evidence/scan-export.csv`: scanner output with CVSS, exposure, and asset criticality
- `evidence/nmap-dc01.txt`: independent verification scan of dc01

## Objectives
1. Rank the findings by **risk**, not by raw CVSS.
2. Find any **false positives** by cross-checking the evidence.
3. Recommend a **compensating control** where patching isn't possible.
4. Break a CVSS v3.1 vector down into its score.

## Grade it
```bash
python3 grader/grade.py run 02
```

## Key concept
Risk = likelihood × impact. A 9.8 on an isolated printer with no known exploit can rank *below*
an 8.1 on your domain controller that has a public exploit. CySA+ PBQs test exactly this.

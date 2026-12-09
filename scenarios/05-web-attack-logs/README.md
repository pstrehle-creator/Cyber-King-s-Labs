# 05 — Web Log Analysis: Enumeration to SQL Injection
**Exams:** CySA+ CS0-003 D1/D2 · PenTest+ PT0-003 D4  **Needs:** nothing (static) · optional live replay  **Time:** ~25 min

## Scenario
web01's reverse proxy logged a burst of odd traffic on 22 Nov. Normal users browse from
ws01 (10.10.10.21). Reconstruct the attack chain from the log alone.

## Evidence
- `evidence/access.log`: nginx combined-format log. Payloads are URL-encoded, so decode them
  (CyberChef, or `python3 -c "import urllib.parse,sys;print(urllib.parse.unquote(sys.argv[1]))" '<str>'`).

## Useful one-liners
```bash
awk '{print $1}' access.log | sort | uniq -c | sort -rn        # requests per IP
awk -F'"' '{print $6}' access.log | sort | uniq -c             # user agents
awk '{print $9}' access.log | sort | uniq -c                   # status codes
```

## Grade it
```bash
python3 grader/grade.py run 05
```

## Live extension
Set DVWA (http://10.10.10.30:8080, default `admin` / `password`) to **Low** security,
reproduce the SQL injection by hand from kali, and then find your requests in
`/var/log/nginx/access.log` on web01 and in Wazuh.

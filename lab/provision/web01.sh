#!/usr/bin/env bash
# web01 — intentionally vulnerable TRAINING web apps (lab network only).
#   :8080  DVWA          (OWASP-style web vulns, adjustable difficulty)
#   :3000  OWASP Juice Shop
#   :22    SSH with auditd logging for blue-team scenarios
set -euo pipefail
apt-get update -y
apt-get install -y docker.io auditd nginx-light
systemctl enable --now docker auditd

docker rm -f dvwa juiceshop 2>/dev/null || true
docker run -d --name dvwa      --restart unless-stopped -p 8080:80   vulnerables/web-dvwa
docker run -d --name juiceshop --restart unless-stopped -p 3000:3000 bkimminich/juice-shop

# Reverse proxy access log in combined format so web attacks show up in the SIEM.
cat > /etc/nginx/sites-available/default <<'NGINX'
server {
  listen 80 default_server;
  access_log /var/log/nginx/access.log combined;
  location /      { proxy_pass http://127.0.0.1:8080; proxy_set_header X-Forwarded-For $remote_addr; }
  location /shop/ { proxy_pass http://127.0.0.1:3000/; }
}
NGINX
systemctl restart nginx

# Low-privilege local user for the Linux privilege-escalation scenario.
id analyst >/dev/null 2>&1 || useradd -m -s /bin/bash analyst
echo "analyst:Summer2026!" | chpasswd
echo "[web01] DVWA :8080 | Juice Shop :3000 | proxy :80"

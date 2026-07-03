# Deploying SafeScan to a VPS

Concrete, copy-pasteable steps for a fresh Ubuntu/Debian VPS with root or sudo access
and a domain name whose DNS **A record already points at the server's public IP**
(DNS propagation can take a while — do this first if you haven't).

Everything below assumes the repo is deployed to `/opt/safescan`. Adjust
`deploy/safescan.service` and `deploy/nginx.conf.example` if you use a different path.

## 1. System prerequisites

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y git nginx

# Node.js 20+ via NodeSource (matches the "engines" field in package.json)
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs

# certbot for free TLS certificates
sudo apt install -y certbot python3-certbot-nginx
```

## 2. Create an unprivileged service user

The app should never run as root.

```bash
sudo useradd --system --home /opt/safescan --shell /usr/sbin/nologin safescan
```

## 3. Deploy the code

This repo is currently local-only (no remote yet). Either push it to a git host first,
or skip git entirely and copy the files straight to the server:

```bash
# Option A — push to GitHub/GitLab/etc. first, then on the server:
sudo git clone <YOUR_REPO_URL> /opt/safescan

# Option B — no git remote: copy directly from your machine instead
#   (run this from your machine, not the server)
rsync -az --exclude node_modules --exclude data/sessions -e ssh ./ youruser@yourserver:/tmp/safescan-upload/
# then on the server:
sudo mv /tmp/safescan-upload /opt/safescan
```

```bash
cd /opt/safescan
sudo npm ci --omit=dev
sudo chown -R safescan:safescan /opt/safescan
```

`data/` (accounts, scan history, sessions) is created automatically on first write —
no manual setup needed beyond the `chown` above so the `safescan` user can write to it.

## 4. Install the systemd service

```bash
sudo cp deploy/safescan.service /etc/systemd/system/safescan.service
sudo systemctl daemon-reload
sudo systemctl enable --now safescan
sudo systemctl status safescan   # should show "active (running)"
```

Logs: `sudo journalctl -u safescan -f`

## 5. Configure nginx + HTTPS

```bash
sudo cp deploy/nginx.conf.example /etc/nginx/sites-available/safescan
sudo sed -i 's/YOUR_DOMAIN/yourdomain.com/' /etc/nginx/sites-available/safescan
sudo ln -s /etc/nginx/sites-available/safescan /etc/nginx/sites-enabled/
sudo nginx -t   # syntax check before reloading
sudo systemctl reload nginx

# Issues a free cert and rewrites the nginx config to add the :80 -> :443 redirect
sudo certbot --nginx -d yourdomain.com
```

## 6. Firewall

Only SSH and nginx (80/443) should be reachable from the internet — the app itself
listens on `127.0.0.1:3000` only in production (see `server.js`), so it's unreachable
directly even without a firewall rule, but the firewall is still worth having as a
second layer:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 'Nginx Full'
sudo ufw enable
sudo ufw status
```

## 7. Verify

```bash
curl -I https://yourdomain.com/api/health
```

Should return `HTTP/2 200`. Then open `https://yourdomain.com` in a browser, create an
account, run a scan, and check the dashboard's live counter updates (confirms the
Socket.IO WebSocket upgrade through nginx is working).

## Redeploying after code changes

```bash
cd /opt/safescan
sudo -u safescan git pull
sudo -u safescan npm ci --omit=dev
sudo systemctl restart safescan
```

## Backups

The entire application state lives in `/opt/safescan/data/*.json` (accounts, scan
history, sessions) plus `session-secret.json`. Back this directory up periodically —
there is no database to separately dump.

```bash
sudo tar -czf safescan-data-backup-$(date +%F).tar.gz -C /opt/safescan data
```

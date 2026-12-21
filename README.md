# SSH Watcher — SOC Playbook

A lightweight Python playbook that monitors a Linux server for brute-force SSH login attempts and sends a push alert when a single IP fails 3+ times within 10 minutes.

Built and running in production on my home-lab server (Kubuntu, Tailscale-only access, key-only SSH).

## How it works
1. Reads SSH authentication logs via `journalctl` (falls back to `/var/log/auth.log`)
2. Counts failed password / invalid user attempts per source IP using regex parsing
3. If any IP hits the threshold (3+ failures), sends an ntfy push alert with the IP, failure count, and usernames tried
4. Runs every 5 minutes via cron; report-only by design — no auto-blocking, analyst makes the call

## Skills demonstrated
- Python log parsing (regex, collections)
- Linux log analysis (journalctl, auth logs)
- SOC alerting workflow / SOAR-style playbook design
- Cron scheduling, environment-variable secrets handling (alert topic never in code)

## Setup
```bash
# test once
NTFY_TOPIC=your-private-topic python3 ssh_watcher.py

# run every 5 minutes
crontab -e
# add: */5 * * * * NTFY_TOPIC=your-private-topic /usr/bin/python3 /path/to/ssh_watcher.py >> /path/to/ssh_watcher.log 2>&1
```

## Roadmap
- GeoIP enrichment on alerting IPs
- Successful-login alerting (impossible-travel style checks)
- Daily summary report
=


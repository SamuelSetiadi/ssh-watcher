#!/usr/bin/env python3
"""SOC playbook: alert on 3+ failed SSH logins from one IP.
Report-only. No blocking. Run on mbpmid2012 (Kubuntu).
Usage: NTFY_TOPIC=your-topic python3 ssh_watcher.py
Reads journalctl for sshd (auth.log fallback), last 10 minutes.
"""
import os, re, subprocess, urllib.request
from collections import Counter
from datetime import datetime

THRESHOLD = 3
WINDOW = "10 minutes ago"
NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "")  # set your private ntfy topic

def get_log_lines():
    try:
        out = subprocess.run(
            ["journalctl", "-u", "ssh", "-u", "sshd", "--since", WINDOW, "--no-pager", "-o", "short-iso"],
            capture_output=True, text=True, timeout=30)
        if out.stdout.strip():
            return out.stdout.splitlines()
    except Exception:
        pass
    try:
        with open("/var/log/auth.log") as f:
            return f.readlines()[-2000:]
    except FileNotFoundError:
        return []

def main():
    ips = Counter()
    users = {}
    for line in get_log_lines():
        if "Failed password" in line or "Invalid user" in line:
            m = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
            u = re.search(r"(?:Failed password for (?:invalid user )?|Invalid user )(\S+)", line)
            if m:
                ip = m.group(1)
                ips[ip] += 1
                if u:
                    users.setdefault(ip, set()).add(u.group(1))

    alerts = [(ip, c) for ip, c in ips.items() if c >= THRESHOLD]
    if not alerts:
        print(f"{datetime.now():%Y-%m-%d %H:%M} OK: no IP with {THRESHOLD}+ failures")
        return

    for ip, count in sorted(alerts, key=lambda x: -x[1]):
        tried = ", ".join(sorted(users.get(ip, []))) or "unknown"
        msg = f"SSH alert: {count} failed logins from {ip} (users tried: {tried})"
        print(msg)
        if NTFY_TOPIC:
            req = urllib.request.Request(
                f"https://ntfy.sh/{NTFY_TOPIC}",
                data=msg.encode(),
                headers={"Title": "SSH failed-login alert", "Priority": "high", "Tags": "warning"})
            try:
                urllib.request.urlopen(req, timeout=10)
            except Exception as e:
                print(f"ntfy send failed: {e}")

if __name__ == "__main__":
    main()

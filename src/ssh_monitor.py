#!/usr/bin/env python3
"""SSH auth log monitor with Discord alerts.

watch   follow the log and send a CRITICAL ALERT for logins from unknown IPs
report  summarize the last 24 hours and send it if any IP reaches the threshold
"""
import argparse
import gzip
import ipaddress
import json
import os
import re
import socket
import sys
import time
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

import requests

BASE = Path(__file__).resolve().parent

HEADER = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"\S+\s+sshd(?:-session|-auth)?(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
REPEATED = re.compile(r"^message repeated (\d+) times: \[\s*(.*?)\s*\]$")

# Usernames are attacker-controlled and may contain spaces or "from 1.2.3.4".
# The greedy user group and the end anchor make sure the REAL source IP is used.
AUTH = re.compile(
    r"^(?P<result>Accepted|Failed|Partial) (?P<method>\S+) for (?:invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$"
)
OTHER = (
    ("invalid_user", re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+) port \d+$")),
    ("blocked", re.compile(r"^User (?P<user>.*) from (?P<ip>\S+) not allowed because .*$")),
    ("preauth", re.compile(
        r"^Connection (?:closed|reset) by (?:(?:authenticating|invalid) user (?P<user>.*) )?"
        r"(?P<ip>\S+) port \d+(?: \[preauth\])?$")),
    ("preauth", re.compile(
        r"^(?:Did not receive identification string|Bad protocol version identification .*?) "
        r"from (?P<ip>\S+)(?: port \d+)?$")),
    ("preauth", re.compile(
        r"^(?:Disconnected from|Disconnecting)(?: (?:authenticating|invalid) user (?P<user>.*))? "
        r"(?P<ip>\S+) port \d+(?::.*)? \[preauth\]$")),
    # The IP comes first here; the text after it can be client-controlled.
    ("preauth", re.compile(
        r"^(?:Unable to negotiate with|banner exchange: Connection from|"
        r"Timeout before authentication for) (?P<ip>\S+) port \d+")),
    ("preauth", re.compile(
        r"^Received disconnect from (?P<ip>\S+) port \d+:.*\[preauth\]$")),
)
RESULTS = {"Accepted": "accepted", "Failed": "denied", "Partial": "partial"}


# ---------- configuration ----------

def load_env(path):
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def config():
    load_env(BASE / ".env")
    threshold = int(os.getenv("THRESHOLD", "10"))
    if threshold < 1:
        sys.exit("THRESHOLD must be at least 1")
    return {
        "webhook": os.getenv("DISCORD_WEBHOOK_URL", ""),
        "threshold": threshold,
        "log": Path(os.getenv("LOG_FILE", "/var/log/auth.log")),
        "allowed": Path(os.getenv("ALLOWED_IPS_FILE", str(BASE / "allowed_ips.txt"))),
        "users": Path(os.getenv("USER_LIST_FILE", str(BASE / "userlist.txt"))),
        "state": Path(os.getenv("STATE_FILE", str(BASE / "state.json"))),
        "geoip": os.getenv("GEOIP", "true").lower() == "true",
        "server": os.getenv("SERVER_NAME") or socket.gethostname(),
    }


def normalize_ip(text):
    ip = ipaddress.ip_address(text.split("%")[0])
    return getattr(ip, "ipv4_mapped", None) or ip


def is_allowed(ip, path):
    """Re-read on every call, so edits apply without a restart. Fails closed."""
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        address = normalize_ip(ip)
    except (OSError, ValueError) as error:
        print(f"WARNING: allow-list check failed: {error}", file=sys.stderr)
        return False
    for line in lines:
        entry = line.split("#")[0].strip()
        if not entry:
            continue
        try:
            if address in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            print(f"WARNING: bad allow-list entry: {entry}", file=sys.stderr)
    return False


def is_user_allowed(user, method, path):
    """Listed users skip critical alerts, but only for public-key logins.

    If password login is ever switched on for that account, it alerts again.
    A missing file just means nobody is exempt.
    """
    if not user or method != "publickey":
        return False
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        return False
    except OSError as error:
        print(f"WARNING: user list could not be read: {error}", file=sys.stderr)
        return False
    return any(line.split("#")[0].strip() == user for line in lines)


# ---------- parsing ----------

def parse_time(text, now):
    if text[0].isdigit():
        stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return stamp.astimezone().replace(tzinfo=None) if stamp.tzinfo else stamp
    for year in (now.year, now.year - 1):  # classic format has no year
        try:
            stamp = datetime.strptime(f"{year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        if stamp <= now + timedelta(days=1):
            return stamp
    return None


def parse_line(line, now=None):
    """Return a list of events (more than one for 'message repeated N times')."""
    header = HEADER.match(line.rstrip("\r\n"))
    if not header:
        return []
    try:
        stamp = parse_time(header["ts"], now or datetime.now())
    except ValueError:
        return []
    message, count = header["msg"].strip(), 1
    if repeated := REPEATED.match(message):
        count, message = int(repeated[1]), repeated[2]
    message = message.removeprefix("error: ").removeprefix("fatal: ")

    if match := AUTH.match(message):
        kind, method = RESULTS[match["result"]], match["method"]
    else:
        for kind, pattern in OTHER:
            if match := pattern.match(message):
                method = None
                break
        else:
            return []
    port = re.search(rf"{re.escape(match['ip'])} port (\d+)", message)
    event = {"port": port[1] if port else None, "time": stamp, "ip": match["ip"], "kind": kind,
             "method": method, "user": match.groupdict().get("user")}
    return [event] * count


# ---------- Discord and GeoIP ----------

def clean(text, limit=60):
    return re.sub(r"[`\x00-\x1f]", "?", str(text))[:limit]


def send(webhook, content, attachment=None, ping=False):
    payload = {"content": content[:2000],
               "allowed_mentions": {"parse": [], "roles": [os.getenv("DISCORD_ROLE_ID", "")] if ping else []}}
    for attempt in range(3):
        try:
            if attachment:
                response = requests.post(
                    webhook, data={"payload_json": json.dumps(payload)},
                    files={"files[0]": ("ssh_report.txt", attachment.encode(), "text/plain")},
                    timeout=20)
            else:
                response = requests.post(webhook, json=payload, timeout=10)
            if response.ok:
                return True
            print(f"Discord returned HTTP {response.status_code}", file=sys.stderr)
            if response.status_code == 429:
                time.sleep(min(float(response.json().get("retry_after", 5)), 60))
                continue
        except (requests.RequestException, ValueError) as error:
            # Don't print the error text: it can contain the secret webhook URL.
            print(f"Discord send failed: {type(error).__name__}", file=sys.stderr)
        time.sleep(2 ** attempt)
    return False


def countries(ips, enabled):
    """Look up public IPs with ip-api.com (free for non-commercial use, HTTP only)."""
    result, public = {}, []
    for ip in ips:
        try:
            if normalize_ip(ip).is_global:
                public.append(ip)
            else:
                result[ip] = "private/local"
        except ValueError:
            pass
    if not enabled:
        return result
    for start in range(0, len(public), 100):
        try:
            response = requests.post(
                "http://ip-api.com/batch?fields=status,country,query",
                json=public[start:start + 100], timeout=10)
            response.raise_for_status()
            for item in response.json():
                if item.get("status") == "success":
                    result[item["query"]] = item["country"]
            if response.headers.get("X-Rl") == "0":
                time.sleep(int(response.headers.get("X-Ttl", 60)) + 1)
        except (requests.RequestException, ValueError) as error:
            print(f"Country lookup failed: {type(error).__name__}", file=sys.stderr)
            break
    return result


# ---------- daily report ----------

def read_events(log, since, until):
    paths = [log.with_name(log.name + ".2.gz"), log.with_name(log.name + ".1"), log]
    for path in paths:
        if path != log and not path.exists():
            continue
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as reader:
            for line in reader:
                for event in parse_line(line, until):
                    if event["time"] and since < event["time"] <= until:
                        yield event


def aggregate(events):
    stats, connections = {}, {}
    for event in events:
        entry = stats.setdefault(
            event["ip"], {"totals": Counter(), "methods": {}, "users": {}})
        # Group log lines by connection (source port) so each one counts once.
        seen = connections.setdefault(event["ip"], {"all": set(), "ok": set(), "pre": set()})
        # Lines without a port can't be grouped, so each counts separately.
        key = event["port"] or object()
        seen["all"].add(key)
        if event["kind"] == "accepted":
            seen["ok"].add(key)
        if event["kind"] == "preauth":
            seen["pre"].add(key)
        else:
            entry["totals"][event["kind"]] += 1
        if event["method"]:
            entry["methods"].setdefault(event["method"], Counter())[event["kind"]] += 1
        if event["user"]:
            entry["users"][clean(event["user"])] = None
    for ip, seen in connections.items():
        stats[ip]["totals"]["failed_conn"] = len(seen["all"] - seen["ok"])
        stats[ip]["totals"]["preauth"] = len(seen["pre"] - seen["ok"])
    return stats


def build_report(stats, cfg, since, until):
    """Return (summary, details), or None if no IP reaches the threshold."""
    flagged = sorted(
        (ip for ip, s in stats.items() if s["totals"]["failed_conn"] >= cfg["threshold"]),
        key=lambda ip: stats[ip]["totals"]["failed_conn"], reverse=True)
    if not flagged:
        return None
    located = countries(flagged, cfg["geoip"])
    total = sum((s["totals"] for s in stats.values()), Counter())

    def counts(t):
        return (f"Failed connections: {t['failed_conn']}\n"
                f"Auth attempts: {t['accepted'] + t['denied']} | Accepted: {t['accepted']} | "
                f"Denied: {t['denied']} | Partial: {t['partial']}\n"
                f"Invalid user: {t['invalid_user']} | Blocked by policy: {t['blocked']} | "
                f"Preauth disconnects: {t['preauth']}")

    period = f"{since:%Y-%m-%d %H:%M} to {until:%Y-%m-%d %H:%M}"
    top = "\n".join(
        f"• `{ip}` ({located.get(ip, 'unknown')}): {stats[ip]['totals']['failed_conn']} failed connections"
        for ip in flagged[:10])
    summary = (f"📊 **SSH daily report: {clean(cfg['server'])}**\n{period}\n"
               f"{len(flagged)} IP(s) with {cfg['threshold']}+ failed connections\n{top}\n"
               + ("(more in the attached file)" if len(flagged) > 10 else ""))

    lines = [f"SSH report, {period}", f"Threshold: {cfg['threshold']} failed connections", ""]
    for ip in flagged:
        s = stats[ip]
        known = "yes" if is_allowed(ip, cfg["allowed"]) else "NO"
        lines += [f"======== {ip} ========",
                  f"Country: {located.get(ip, 'unknown')} | On allow-list: {known}",
                  counts(s["totals"])]
        for method, c in sorted(s["methods"].items()):
            lines.append(f"  {method}: {c['accepted']} accepted, "
                         f"{c['denied']} denied, {c['partial']} partial")
        users = list(s["users"])
        more = f" (+{len(users) - 20} more)" if len(users) > 20 else ""
        lines += [f"Users: {', '.join(users[:20]) or '-'}{more}", ""]
    lines += ["======== OVERALL (all IPs) ========", f"Unique IPs: {len(stats)}", counts(total)]
    return summary, "\n".join(lines)


def report(cfg, dry_run):
    until = datetime.now()
    since = until - timedelta(hours=24)
    result = build_report(aggregate(read_events(cfg["log"], since, until)), cfg, since, until)
    if result is None:
        print("No IP reached the threshold; nothing sent.")
    elif dry_run:
        print(*result, sep="\n\n")
    elif not send(cfg["webhook"], *result):
        sys.exit("Report could not be sent.")


# ---------- real-time watcher ----------

def load_state(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except ValueError:
        print("WARNING: state file is damaged; starting fresh", file=sys.stderr)
        return {}


def save_state(path, state):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(state))
    temp.replace(path)


def read_new(path, offset):
    """Return complete new lines and the new offset."""
    with open(path, "rb") as reader:
        reader.seek(offset)
        data = reader.read()
    end = data.rfind(b"\n") + 1
    return data[:end].decode("utf-8", "replace").splitlines(), offset + end


def poll(cfg, state):
    """Read new log lines and queue alerts. Survives restarts and log rotation."""
    log = cfg["log"]
    info = log.stat()
    if "inode" not in state:  # first run: don't alert on old history
        state.update(inode=info.st_ino, offset=info.st_size, pending=[])
        return
    lines = []
    if state["inode"] != info.st_ino:  # rotated: finish the old file first
        old = log.with_name(log.name + ".1")
        if old.exists() and old.stat().st_ino == state["inode"]:
            lines, _ = read_new(old, state["offset"])
        state.update(inode=info.st_ino, offset=0)
    elif info.st_size < state["offset"]:  # truncated
        state["offset"] = 0
    new, state["offset"] = read_new(log, state["offset"])
    for line in lines + new:
        for event in parse_line(line)[:1]:
            if event["kind"] != "accepted" or is_allowed(event["ip"], cfg["allowed"]):
                continue
            if is_user_allowed(event["user"], event["method"], cfg["users"]):
                print(f"No alert: {clean(event['user'])} from {clean(event['ip'])} "
                      f"is on the user list", flush=True)
                continue
            state["pending"].append({
                "ip": event["ip"], "user": event["user"], "method": event["method"],
                "time": f"{event['time']:%Y-%m-%d %H:%M:%S}"})


def deliver(cfg, state):
    while state.get("pending"):
        a = state["pending"][0]
        country = countries([a["ip"]], cfg["geoip"]).get(a["ip"], "unknown")
        message = (f"<@&{os.getenv('DISCORD_ROLE_ID', '')}> 🚨 **CRITICAL ALERT: SSH login from unknown IP**\n"
                   f"Server: `{clean(cfg['server'])}`\nIP: `{clean(a['ip'])}` ({country})\n"
                   f"User: `{clean(a['user'])}`\nMethod: `{clean(a['method'])}`\n"
                   f"Time: {a['time']}")
        if not send(cfg["webhook"], message, ping=True):
            return  # stays queued and is retried
        state["pending"].pop(0)
        save_state(cfg["state"], state)


def watch(cfg):
    state = load_state(cfg["state"])
    print(f"Watching {cfg['log']}")
    while True:
        try:
            poll(cfg, state)
            save_state(cfg["state"], state)
        except FileNotFoundError as error:
            print(f"Waiting for file: {error.filename}", file=sys.stderr)
        deliver(cfg, state)
        time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description="SSH log monitor with Discord alerts")
    parser.add_argument("command", choices=["watch", "report", "test"])
    parser.add_argument("--dry-run", action="store_true", help="print the report, don't send")
    args = parser.parse_args()
    cfg = config()
    if not cfg["webhook"] and not args.dry_run:
        sys.exit("DISCORD_WEBHOOK_URL is missing from .env")
    if args.command == "watch":
        watch(cfg)
    elif args.command == "report":
        report(cfg, args.dry_run)
    elif not send(cfg["webhook"], f"✅ SSH monitor test from `{clean(cfg['server'])}`"):
        sys.exit(1)


if __name__ == "__main__":
    main()

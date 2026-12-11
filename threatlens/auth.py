"""Linux authentication logs (sshd / sudo in /var/log/auth.log style).

Pipeline: raw lines -> parsed events -> per-IP 5-minute windows -> rules + ML.
Known limitations: syslog lines carry no year (we assume the current one),
and low-and-slow attacks spread over many windows can slip past 5-minute windows.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable

import numpy as np
import pandas as pd

WINDOW = "5min"
AUTH_FEATURES = ["n_events", "n_failed", "n_accepted", "n_distinct_users", "n_invalid_user",
                 "failure_ratio", "min_gap_s", "offhours", "root_attempts"]
SHELLS = {"bash", "sh", "zsh", "dash", "su", "ksh"}

_LINE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
                   r"(?P<proc>[\w\-/\.]+?)(?:\[\d+\])?:\s+(?P<msg>.*)$")
_FAILED = re.compile(r"Failed (?P<method>[\w-]+) for (?P<invalid>invalid user )?(?P<user>\S+) "
                     r"from (?P<ip>[0-9a-fA-F\.:]+) port \d+")
_ACCEPTED = re.compile(r"Accepted (?P<method>[\w-]+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F\.:]+) port \d+")
_SUDO = re.compile(r"^\s*(?P<user>\S+)\s*:\s*(?:TTY=\S+\s*;\s*)?PWD=\S+\s*;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$")

EVENT_COLS = ["timestamp", "host", "event", "user", "src_ip", "method", "invalid_user", "command", "target_user"]


def parse_auth_lines(lines: list[str], year: int | None = None) -> pd.DataFrame:
    year = year or datetime.now().year
    rows = []
    for line in lines:
        m = _LINE.match(line.strip())
        if not m:
            continue
        try:
            ts = datetime.strptime(f"{year} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        base = {"timestamp": ts, "host": m["host"], "event": None, "user": None, "src_ip": None,
                "method": None, "invalid_user": False, "command": None, "target_user": None}
        msg, proc = m["msg"], m["proc"]
        if proc.startswith("sshd"):
            if (f := _FAILED.search(msg)):
                base.update(event="failed", user=f["user"], src_ip=f["ip"], method=f["method"],
                            invalid_user=bool(f["invalid"]))
            elif (a := _ACCEPTED.search(msg)):
                base.update(event="accepted", user=a["user"], src_ip=a["ip"], method=a["method"])
        elif proc == "sudo" and (s := _SUDO.match(msg)):
            base.update(event="sudo", user=s["user"], target_user=s["target"], command=s["cmd"].strip())
        if base["event"]:
            rows.append(base)
    df = pd.DataFrame(rows, columns=EVENT_COLS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["invalid_user"] = df["invalid_user"].astype(bool)
    return df


def build_windows(events: pd.DataFrame) -> pd.DataFrame:
    """Aggregate SSH events per (source IP, 5-minute window) into ML/rule features."""
    ssh = events[events["event"].isin(["failed", "accepted"]) & events["src_ip"].notna()].copy()
    cols = ["src_ip", "window"] + AUTH_FEATURES + ["fails_before_success", "n_pubkey", "users"]
    if ssh.empty:
        return pd.DataFrame(columns=cols)
    ssh["window"] = ssh["timestamp"].dt.floor(WINDOW)
    rows = []
    for (ip, w), g in ssh.groupby(["src_ip", "window"]):
        g = g.sort_values("timestamp")
        failed, acc = g[g["event"] == "failed"], g[g["event"] == "accepted"]
        gaps = g["timestamp"].diff().dt.total_seconds().dropna()
        n = len(g)
        rows.append({
            "src_ip": ip, "window": w, "n_events": n, "n_failed": len(failed), "n_accepted": len(acc),
            "n_distinct_users": int(g["user"].nunique()), "n_invalid_user": int(failed["invalid_user"].sum()),
            "failure_ratio": len(failed) / n, "min_gap_s": float(gaps.min()) if len(gaps) else 300.0,
            "offhours": int(w.hour < 6), "root_attempts": int((g["user"] == "root").sum()),
            "fails_before_success": int((failed["timestamp"] <= acc["timestamp"].max()).sum()) if len(acc) else 0,
            "n_pubkey": int((acc["method"] == "publickey").sum()),
            "users": ",".join(sorted(g["user"].astype(str).unique())[:8]),
        })
    return pd.DataFrame(rows)[cols]


@dataclass(frozen=True)
class AuthRule:
    name: str
    attack_type: str
    technique_id: str
    technique_name: str
    cond: Callable[[pd.DataFrame], pd.Series]
    reason: Callable[[pd.Series], str]


AUTH_RULES = [
    AuthRule("ssh_brute_force", "SSH Brute Force", "T1110.001", "Password Guessing",
             lambda d: (d["n_failed"] >= 10) & (d["n_distinct_users"] <= 3),
             lambda r: f"{r['n_failed']} failed SSH logins from {r['src_ip']} in 5 min against user(s) {r['users']}"),
    AuthRule("password_spray", "Password Spraying", "T1110.003", "Password Spraying",
             lambda d: (d["n_distinct_users"] >= 5) & (d["n_failed"] >= 5) & (d["n_invalid_user"] < d["n_failed"] * 0.5),
             lambda r: f"{r['n_failed']} failures across {r['n_distinct_users']} different valid accounts from {r['src_ip']} in 5 min"),
    AuthRule("user_enumeration", "User Enumeration", "T1087", "Account Discovery",
             lambda d: d["n_invalid_user"] >= 5,
             lambda r: f"{r['n_invalid_user']} attempts with non-existent usernames from {r['src_ip']} in 5 min"),
    AuthRule("success_after_failures", "Possible Account Compromise", "T1078", "Valid Accounts",
             lambda d: (d["fails_before_success"] >= 3) & (d["n_accepted"] >= 1),
             lambda r: f"Successful login from {r['src_ip']} right after {r['fails_before_success']} failures (users: {r['users']})"),
    AuthRule("root_login_attempts", "Root Login Attempts", "T1078.003", "Valid Accounts: Local Accounts",
             lambda d: (d["root_attempts"] >= 3) & (d["n_failed"] < 10),
             lambda r: f"{r['root_attempts']} SSH attempts as root from {r['src_ip']} in 5 min"),
    AuthRule("off_hours_login", "Off-Hours Login", "T1078", "Valid Accounts",
             lambda d: ((d["n_accepted"] - d["n_pubkey"]) >= 1) & (d["offhours"] == 1),  # key-based automation excluded
             lambda r: f"Successful password login from {r['src_ip']} at {r['window']:%H:%M} (outside 06:00-24:00 normal hours) as {r['users']}"),
]


def run_auth_rules(windows: pd.DataFrame) -> pd.DataFrame:
    return pd.DataFrame({r.name: r.cond(windows) for r in AUTH_RULES}, index=windows.index)


def is_sudo_shell(row) -> bool:
    cmd = (row["command"] or "").split()
    return bool(cmd) and row["target_user"] == "root" and cmd[0].split("/")[-1] in SHELLS


# ----------------------------------------------------------------- synthetic
def make_synthetic_auth(days: int = 5, seed: int = 0, start: datetime | None = None):
    """Fake auth.log lines + {attacker_ip: attack_name}. For testing only."""
    rng = np.random.default_rng(seed)
    start = start or datetime(2026, 12, 1)
    ev: list[tuple[datetime, str]] = []

    def line(ts, proc, msg):
        ev.append((ts, f"{ts.strftime('%b')} {ts.day:2d} {ts:%H:%M:%S} web01 {proc}: {msg}"))

    def ssh(ts, kind, user, ip, invalid=False, method="password"):
        pid = int(rng.integers(1000, 30000))
        if kind == "fail":
            line(ts, f"sshd[{pid}]", f"Failed password for {'invalid user ' if invalid else ''}{user} from {ip} port {int(rng.integers(20000, 60000))} ssh2")
        else:
            line(ts, f"sshd[{pid}]", f"Accepted {method} for {user} from {ip} port {int(rng.integers(20000, 60000))} ssh2")

    users = {"alice": "10.0.0.11", "bob": "10.0.0.12", "carol": "10.0.0.13", "dave": "10.0.0.14"}
    for d in range(days):
        day = start + timedelta(days=d)
        for u, ip in users.items():
            for _ in range(int(rng.integers(1, 4))):
                t = day + timedelta(hours=int(rng.integers(8, 18)), minutes=int(rng.integers(0, 60)), seconds=int(rng.integers(0, 60)))
                if rng.random() < 0.15:
                    for k in range(int(rng.integers(1, 3))):
                        ssh(t + timedelta(seconds=k * 5), "fail", u, ip)
                    t += timedelta(seconds=15)
                ssh(t, "ok", u, ip)
                if rng.random() < 0.3:
                    line(t + timedelta(seconds=20), "sudo", f"{u} : TTY=pts/0 ; PWD=/home/{u} ; USER=root ; COMMAND=/usr/bin/apt update")
        for h in range(24):  # automation: hourly key-based deploy
            ssh(day + timedelta(hours=h, minutes=2), "ok", "deploy", "10.0.0.50", method="publickey")
    line(start + timedelta(days=1, hours=14), "sudo", "carol : TTY=pts/1 ; PWD=/home/carol ; USER=root ; COMMAND=/bin/bash")
    ssh(start + timedelta(days=2, hours=3, minutes=12), "ok", "bob", users["bob"])  # legit but off-hours

    attacks: dict[str, str] = {}

    def when():
        return start + timedelta(days=int(rng.integers(1, max(days - 1, 2))), hours=int(rng.integers(0, 24)), minutes=int(rng.integers(0, 50)))

    for ip, usr, n in [("203.0.113.9", ["root", "admin", "ubuntu"], 60), ("198.51.100.23", ["root"], 40)]:
        t = when(); attacks[ip] = "SSH Brute Force"
        for k in range(n):
            u = usr[k % len(usr)]
            ssh(t + timedelta(seconds=k * 3), "fail", u, ip, invalid=(u == "admin"))
    ip = "198.51.100.77"; attacks[ip] = "Password Spraying"; t = when()
    svc = ["postgres", "git", "www-data", "mysql", "backup", "deploy", "jenkins", "oracle", "test", "ftp"]
    for k in range(30):
        ssh(t + timedelta(seconds=k * 7), "fail", svc[k % len(svc)], ip)
    ip = "192.0.2.44"; attacks[ip] = "User Enumeration"; t = when()
    for k, name in enumerate(["oracle1", "admin1", "guest", "test1", "user", "postgres1", "ftpuser", "pi", "support", "info",
                              "tomcat", "nagios", "hadoop", "vagrant", "ec2-user", "zabbix", "mongo", "redis", "kafka", "sam"]):
        ssh(t + timedelta(seconds=k * 4), "fail", name, ip, invalid=True)
    ip = "203.0.113.99"; attacks[ip] = "Possible Account Compromise"; t = when()
    for k in range(15):
        ssh(t + timedelta(seconds=k * 5), "fail", "alice", ip)
    ssh(t + timedelta(seconds=90), "ok", "alice", ip)
    line(t + timedelta(seconds=110), "sudo", "alice : TTY=pts/2 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash")

    ev.sort(key=lambda x: x[0])
    return [l for _, l in ev], attacks

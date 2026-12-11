"""Network rules mapped to MITRE ATT&CK, each with a human-readable reason.

Rules are the BASELINE the ML models must beat. Thresholds are calibrated on
benign training data only (never on test data).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import pandas as pd

COMMON_PORTS = {20, 21, 22, 23, 25, 53, 80, 110, 123, 143, 443, 445, 993, 995, 3389, 8080}
LOGIN_PORTS = {21, 22, 23, 3389}
WEB_PORTS = {80, 443, 8080}


@dataclass(frozen=True)
class Rule:
    name: str
    attack_type: str
    technique_id: str
    technique_name: str
    description: str
    check: Callable[[pd.DataFrame, dict], pd.Series]
    reason: Callable[[pd.Series, dict], str]


def calibrate_thresholds(benign: pd.DataFrame, quantile: float = 0.95) -> dict:
    web = benign[benign["Destination Port"].isin(WEB_PORTS)]
    src = web if len(web) else benign
    return {"pps_high": float(src["Flow Packets/s"].quantile(quantile))}


def _port_scan(df, t):
    return ((df["Total Fwd Packets"] <= 2) & (df["Total Backward Packets"] <= 1)
            & (~df["Destination Port"].isin(COMMON_PORTS)))


def _brute_force(df, t):
    return (df["Destination Port"].isin(LOGIN_PORTS)
            & df["Total Fwd Packets"].between(4, 40) & df["Total Backward Packets"].between(4, 40)
            & (df["Fwd Packet Length Mean"] < 120) & (df["Bwd Packet Length Mean"] < 150))


def _dos(df, t):
    return (df["Destination Port"].isin(WEB_PORTS) & (df["Total Fwd Packets"] >= 8)
            & (df["Total Backward Packets"] <= 3) & (df["Flow Packets/s"] > t["pps_high"]))


RULES = [
    Rule("port_scan", "Port Scan", "T1046", "Network Service Discovery",
         "Few-packet probes to uncommon destination ports", _port_scan,
         lambda r, t: (f"{r['Total Fwd Packets']:.0f} probe packet(s) to uncommon port "
                       f"{r['Destination Port']:.0f} with at most {r['Total Backward Packets']:.0f} reply")),
    Rule("brute_force", "Brute Force", "T1110", "Brute Force",
         "Many short, small-payload exchanges on SSH/FTP/Telnet/RDP", _brute_force,
         lambda r, t: (f"{r['Total Fwd Packets']:.0f} fwd / {r['Total Backward Packets']:.0f} bwd small "
                       f"packets on login port {r['Destination Port']:.0f} "
                       f"(mean payload {r['Fwd Packet Length Mean']:.0f} bytes)")),
    Rule("dos_flood", "DoS/DDoS", "T1498", "Network Denial of Service",
         "High packet rate, one-sided traffic to a web port", _dos,
         lambda r, t: (f"{r['Flow Packets/s']:,.0f} packets/s to web port {r['Destination Port']:.0f} "
                       f"(normal 95th percentile {t['pps_high']:,.0f}) with only "
                       f"{r['Total Backward Packets']:.0f} reply packet(s)")),
]
RULES_BY_NAME = {r.name: r for r in RULES}


def run_rules(df: pd.DataFrame, thresholds: dict) -> pd.DataFrame:
    return pd.DataFrame({r.name: r.check(df, thresholds) for r in RULES}, index=df.index)

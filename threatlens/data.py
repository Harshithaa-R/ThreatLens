"""Network-flow data: load, clean, and synthesise (for testing only).

Real target dataset: CIC-IDS2017 (CICFlowMeter CSVs). The synthetic generator
exists so the code can be tested without the large download. NEVER quote
results from synthetic data on a resume.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

LABEL_COL = "Label"
BENIGN = "BENIGN"
OPTIONAL_COLS = ["Source IP", "Timestamp"]  # present in some CIC-IDS2017 exports

FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Flow Bytes/s",
    "Flow Packets/s", "SYN Flag Count", "RST Flag Count", "ACK Flag Count",
    "Fwd Packet Length Mean", "Bwd Packet Length Mean", "Flow IAT Mean",
]


def clean(df: pd.DataFrame) -> pd.DataFrame:
    """Normalise headers, drop bad rows, add binary `is_attack` (training data)."""
    df = df.copy()
    df.columns = df.columns.str.strip()  # CIC CSVs have leading spaces in headers
    missing = [c for c in FEATURES + [LABEL_COL] if c not in df.columns]
    if missing:
        raise ValueError(f"Missing expected columns: {missing}")
    keep = FEATURES + [c for c in OPTIONAL_COLS if c in df.columns] + [LABEL_COL]
    df = df[keep]
    df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")
    df = df.replace([np.inf, -np.inf], np.nan).dropna()  # inf appears when duration is 0
    df = df.drop_duplicates()
    df[LABEL_COL] = df[LABEL_COL].astype(str).str.strip()
    df["is_attack"] = (df[LABEL_COL] != BENIGN).astype(int)
    return df.reset_index(drop=True)


def prepare_flows(df: pd.DataFrame) -> pd.DataFrame:
    """Inference-time cleaning: keep every row (so alerts map back), no labels needed."""
    df = df.copy()
    df.columns = df.columns.str.strip()
    missing = [c for c in FEATURES if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required flow features: {missing}")
    df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")
    df[FEATURES] = df[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return df.reset_index(drop=True)


def load_cic_ids(path: str | Path) -> pd.DataFrame:
    """Load one CIC-IDS2017 CSV, or every CSV in a folder, and clean it."""
    p = Path(path)
    files = sorted(p.glob("*.csv")) if p.is_dir() else [p]
    if not files:
        raise FileNotFoundError(f"No CSV files found at {p}")
    frames = [pd.read_csv(f, encoding="latin1", low_memory=False) for f in files]
    return clean(pd.concat(frames, ignore_index=True))


# ----------------------------------------------------------------- synthetic
def _build(port, fwd, bwd, dur, fwd_len, bwd_len, syn, rst, ack, label) -> pd.DataFrame:
    dur = np.maximum(dur, 1.0)
    fwd = np.maximum(fwd, 1)
    bwd = np.maximum(bwd, 0)
    secs = dur / 1e6
    total = fwd + bwd
    return pd.DataFrame({
        "Destination Port": port, "Flow Duration": dur,
        "Total Fwd Packets": fwd, "Total Backward Packets": bwd,
        "Total Length of Fwd Packets": fwd_len, "Total Length of Bwd Packets": bwd_len,
        "Flow Bytes/s": (fwd_len + bwd_len) / secs, "Flow Packets/s": total / secs,
        "SYN Flag Count": syn, "RST Flag Count": rst, "ACK Flag Count": ack,
        "Fwd Packet Length Mean": fwd_len / fwd,
        "Bwd Packet Length Mean": np.where(bwd > 0, bwd_len / np.maximum(bwd, 1), 0.0),
        "Flow IAT Mean": dur / np.maximum(total, 1), LABEL_COL: label,
    })


def make_synthetic(n_benign: int = 20000, n_attack_each: int = 1500, seed: int = 0) -> pd.DataFrame:
    """Fake-but-plausible flows with Source IP + Timestamp (last 24h) for testing."""
    rng = np.random.default_rng(seed)
    now = pd.Timestamp(datetime.now(timezone.utc).replace(tzinfo=None, second=0, microsecond=0))
    parts = []

    def stamp(df, ips, bursty):
        n = len(df)
        df["Source IP"] = rng.choice(ips, n)
        if bursty:  # attacks arrive in a few short bursts
            starts = now - pd.to_timedelta(rng.uniform(3600, 82800, 4), unit="s")
            pick = rng.integers(0, 4, n)
            ts = starts[pick] + pd.to_timedelta(rng.uniform(0, 300, n), unit="s")
        else:
            ts = now - pd.to_timedelta(rng.uniform(0, 86400, n), unit="s")
        df["Timestamp"] = pd.DatetimeIndex(ts).strftime("%Y-%m-%d %H:%M:%S")
        return df

    # benign
    n = n_benign
    port = rng.choice([80, 443, 53, 22, 8080, 123, 445], size=n,
                      p=[0.30, 0.38, 0.12, 0.04, 0.04, 0.05, 0.07])
    fwd = 1 + rng.poisson(8, n)
    bwd = rng.poisson(6, n)
    dur = rng.lognormal(10, 2, n)
    dns_like = np.isin(port, [53, 123]) & (rng.random(n) < 0.8)
    fwd, bwd = np.where(dns_like, 1, fwd), np.where(dns_like, 1, bwd)
    dur = np.where(dns_like, rng.lognormal(7, 1, n), dur)
    benign = _build(port, fwd, bwd, dur, fwd * rng.lognormal(4.5, 1, n), bwd * rng.lognormal(5.5, 1.2, n),
                    rng.binomial(1, 0.5, n), rng.binomial(1, 0.05, n), rng.binomial(1, 0.9, n), BENIGN)
    parts.append(stamp(benign, [f"10.0.{a}.{b}" for a in range(4) for b in range(1, 51)], False))

    # port scan
    n = n_attack_each
    port = np.where(rng.random(n) < 0.15, rng.choice([80, 443, 22], n), rng.integers(1, 65536, n))
    scan = _build(port, rng.choice([1, 2], n, p=[0.8, 0.2]), rng.choice([0, 1], n, p=[0.4, 0.6]),
                  rng.lognormal(4, 1, n), rng.choice([0, 6], n), np.zeros(n), np.ones(n),
                  rng.binomial(1, 0.6, n), np.zeros(n), "PortScan")
    parts.append(stamp(scan, ["203.0.113.50", "203.0.113.51"], True))

    # brute force on SSH / FTP
    n = n_attack_each
    port = rng.choice([21, 22], n)
    fwd, bwd = rng.integers(4, 26, n), rng.integers(4, 26, n)
    brute = _build(port, fwd, bwd, rng.lognormal(13.5, 0.4, n), fwd * rng.uniform(5, 40, n),
                   bwd * rng.uniform(10, 80, n), np.ones(n), rng.binomial(1, 0.3, n), np.ones(n),
                   np.where(port == 22, "SSH-Patator", "FTP-Patator"))
    parts.append(stamp(brute, ["198.51.100.23", "198.51.100.77"], True))

    # DoS
    n = n_attack_each
    fwd, bwd = rng.integers(8, 150, n), rng.integers(0, 4, n)
    dos = _build(rng.choice([80, 8080], n, p=[0.8, 0.2]), fwd, bwd, rng.lognormal(9, 1.2, n),
                 fwd * rng.uniform(0, 300, n), bwd * rng.uniform(0, 100, n),
                 rng.binomial(1, 0.7, n), rng.binomial(1, 0.1, n), np.ones(n), "DoS Hulk")
    parts.append(stamp(dos, ["192.0.2.10", "192.0.2.11", "192.0.2.12"], True))

    df = pd.concat(parts, ignore_index=True).sample(frac=1, random_state=seed).reset_index(drop=True)
    return clean(df)

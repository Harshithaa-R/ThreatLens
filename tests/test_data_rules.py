import numpy as np
import pandas as pd

from threatlens.data import FEATURES, clean, make_synthetic, prepare_flows
from threatlens.rules import calibrate_thresholds, run_rules


def _row(**kw):
    base = {c: 0.0 for c in FEATURES}
    base.update(kw)
    return pd.DataFrame([base])


def test_clean_strips_headers_and_drops_inf():
    df = make_synthetic(n_benign=200, n_attack_each=20)
    raw = df[FEATURES + ["Label"]].copy()
    raw.columns = [" " + c for c in raw.columns]
    raw.iloc[0, raw.columns.get_loc(" Flow Bytes/s")] = np.inf
    out = clean(raw)
    assert "Flow Bytes/s" in out.columns and np.isfinite(out[FEATURES].to_numpy()).all()


def test_prepare_flows_keeps_all_rows_and_fills_inf():
    row = _row(**{"Flow Bytes/s": np.inf})
    out = prepare_flows(row)
    assert len(out) == 1 and out["Flow Bytes/s"].iloc[0] == 0.0


def test_port_scan_rule():
    odd = _row(**{"Destination Port": 31337, "Total Fwd Packets": 1})
    https = _row(**{"Destination Port": 443, "Total Fwd Packets": 1, "Total Backward Packets": 1})
    assert run_rules(odd, {"pps_high": 1e9})["port_scan"].iloc[0]
    assert not run_rules(https, {"pps_high": 1e9})["port_scan"].iloc[0]


def test_thresholds_from_benign_only():
    df = make_synthetic(n_benign=2000, n_attack_each=100)
    assert calibrate_thresholds(df[df["is_attack"] == 0])["pps_high"] > 0

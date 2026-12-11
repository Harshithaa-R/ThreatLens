"""Fit all detectors and bundle them into one file the API can load."""
from __future__ import annotations

import joblib

from .auth import AUTH_FEATURES
from .data import FEATURES, LABEL_COL
from .explain import fit_baseline
from .ml import train_isolation_forest, train_random_forest
from .rules import calibrate_thresholds


def fit_network(train_df, contamination: float = 0.01) -> dict:
    benign = train_df[train_df["is_attack"] == 0]
    rf = train_random_forest(train_df[FEATURES], train_df[LABEL_COL])
    return {
        "thresholds": calibrate_thresholds(benign),
        "iso": train_isolation_forest(benign[FEATURES], contamination),
        "rf": rf,
        "flow_baseline": fit_baseline(benign[FEATURES], rf.named_steps["rf"].feature_importances_),
    }


def fit_auth(normal_windows, contamination: float = 0.08) -> dict:
    return {
        "auth_model": train_isolation_forest(normal_windows[AUTH_FEATURES], contamination),
        "auth_baseline": fit_baseline(normal_windows[AUTH_FEATURES]),
    }


def save_bundle(bundle: dict, path) -> None:
    from pathlib import Path
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path)

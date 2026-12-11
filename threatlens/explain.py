"""Explainability: WHY was this event flagged?

For each flagged row we compare its features to a baseline of normal behaviour
(median and MAD in log space) and rank features by  |robust z-score| x weight,
where weight = the Random Forest's feature importance when available. This is a
simple, transparent deviation explanation, not SHAP.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from .ml import signed_log1p


@dataclass
class Baseline:
    features: list
    med_log: np.ndarray
    mad_log: np.ndarray
    med_raw: np.ndarray
    weights: np.ndarray


def fit_baseline(X_normal: pd.DataFrame, importances=None) -> Baseline:
    arr = X_normal.to_numpy(dtype=float)
    lg = signed_log1p(arr)
    med = np.median(lg, axis=0)
    mad = np.maximum(1.4826 * np.median(np.abs(lg - med), axis=0), 0.1)  # floor avoids /0
    w = np.ones(arr.shape[1]) if importances is None else np.asarray(importances, dtype=float)
    return Baseline(list(X_normal.columns), med, mad, np.median(arr, axis=0), w)


def deviations(b: Baseline, row: pd.Series, k: int = 3) -> list[dict]:
    vals = row[b.features].to_numpy(dtype=float)
    z = (signed_log1p(vals) - b.med_log) / b.mad_log
    order = np.argsort(-np.abs(z) * b.weights)[:k]
    return [{"feature": b.features[i], "value": float(vals[i]), "normal_median": float(b.med_raw[i]),
             "direction": "above" if z[i] > 0 else "below", "robust_z": round(float(z[i]), 2)}
            for i in order]


def describe(devs: list[dict]) -> str:
    return "; ".join(f"{d['feature']} = {d['value']:,.4g} ({d['direction']} normal, typical {d['normal_median']:,.4g})"
                     for d in devs)

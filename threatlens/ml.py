"""ML detectors.

- IsolationForest: unsupervised, trained on NORMAL data only; flags anything unusual.
- RandomForest: supervised; learns attack types from labelled examples.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from .data import LABEL_COL


def signed_log1p(x):
    """Squash heavy-tailed features (bytes/s spans ~10 orders of magnitude)."""
    return np.sign(x) * np.log1p(np.abs(x))


def split_data(df: pd.DataFrame, test_size: float = 0.3, seed: int = 42):
    counts = df[LABEL_COL].value_counts()
    strat = df[LABEL_COL] if counts.min() >= 2 else df["is_attack"]
    return train_test_split(df, test_size=test_size, random_state=seed, stratify=strat)


def train_isolation_forest(X_normal: pd.DataFrame, contamination: float = 0.01, seed: int = 42):
    pipe = Pipeline([
        ("log", FunctionTransformer(signed_log1p)),
        ("scale", StandardScaler()),
        ("iforest", IsolationForest(n_estimators=200, contamination=contamination,
                                    random_state=seed, n_jobs=-1)),
    ])
    return pipe.fit(X_normal)


def predict_anomaly(model, X: pd.DataFrame) -> np.ndarray:
    return (model.predict(X) == -1).astype(int)  # sklearn: -1 = anomaly


def anomaly_score(model, X: pd.DataFrame) -> np.ndarray:
    """0..1 relative anomaly score (higher = stranger)."""
    return np.clip(-model.decision_function(X) * 4, 0, 1)


def train_random_forest(X: pd.DataFrame, y: pd.Series, seed: int = 42):
    pipe = Pipeline([
        ("log", FunctionTransformer(signed_log1p)),
        ("rf", RandomForestClassifier(n_estimators=100, class_weight="balanced_subsample",
                                      n_jobs=-1, random_state=seed)),
    ])
    return pipe.fit(X, y)


"""Honest metrics: precision, recall, false-positive rate."""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

from .data import LABEL_COL


def binary_metrics(y_true, y_pred) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"precision": precision, "recall": recall, "false_positive_rate": fpr, "f1": f1,
            "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn)}


def detection_rate_by_attack(test: pd.DataFrame, preds: dict[str, np.ndarray]) -> pd.DataFrame:
    rows = {}
    for label, group in test[test["is_attack"] == 1].groupby(LABEL_COL):
        pos = test.index.get_indexer(group.index)
        rows[label] = {name: float(np.asarray(p)[pos].mean()) for name, p in preds.items()}
        rows[label]["n_flows"] = len(group)
    return pd.DataFrame(rows).T

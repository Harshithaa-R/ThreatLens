"""Detection engine: turns raw flows / auth logs into explained alerts."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd

from .alerts import TECHNIQUES, Alert, canonical, severity
from .auth import (AUTH_FEATURES, AUTH_RULES, build_windows, is_sudo_shell, parse_auth_lines,
                   run_auth_rules)
from .data import BENIGN, FEATURES, prepare_flows
from .explain import deviations, describe
from .ml import anomaly_score, predict_anomaly
from .rules import RULES_BY_NAME, run_rules

MIN_ANOMALY_FLOWS = 3  # isolation-forest-only flows are noisy; require a small cluster


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0).isoformat()


class DetectionEngine:
    def __init__(self, bundle: dict):
        self.b = bundle

    @classmethod
    def load(cls, path) -> "DetectionEngine":
        return cls(joblib.load(path))

    # ------------------------------------------------------------ network
    def analyze_flows(self, df: pd.DataFrame) -> list[Alert]:
        X = prepare_flows(df)
        n = len(X)
        if n == 0:
            return []
        b, feats = self.b, X[FEATURES]
        hits = run_rules(X, b["thresholds"])
        hit_arr, rule_names = hits.to_numpy(), list(hits.columns)
        iso_flag = predict_anomaly(b["iso"], feats).astype(bool)
        iso_score = anomaly_score(b["iso"], feats)
        proba = b["rf"].predict_proba(feats)
        classes = np.asarray(b["rf"].classes_)
        top = proba.argmax(axis=1)
        rf_label, rf_conf = classes[top], proba[np.arange(n), top]
        rf_flag = rf_label != BENIGN

        entity = X["Source IP"].fillna("unknown").astype(str) if "Source IP" in X else pd.Series(["unknown"] * n)
        if "Timestamp" in X:
            ts = pd.to_datetime(X["Timestamp"], errors="coerce")
        else:
            ts = pd.Series(pd.NaT, index=X.index)
        bucket = ts.dt.floor("h")

        groups: dict = {}
        for i in np.flatnonzero(hit_arr.any(axis=1) | rf_flag | iso_flag):
            rn = [rule_names[j] for j in np.flatnonzero(hit_arr[i])]
            dets, scores = [f"rule:{r}" for r in rn], [1.0] * len(rn)
            if rf_flag[i]:
                dets.append("random_forest"); scores.append(float(rf_conf[i]))
            if iso_flag[i]:
                dets.append("isolation_forest"); scores.append(float(iso_score[i]))
            if rf_flag[i]:
                fam = canonical(str(rf_label[i]))
            elif rn:
                fam = RULES_BY_NAME[rn[0]].attack_type
            else:
                fam = "Anomalous Traffic"
            g = groups.setdefault((entity.iat[i], bucket.iat[i], fam),
                                  {"count": 0, "dets": set(), "best": (-1.0, i), "rf": Counter(), "times": []})
            g["count"] += 1
            g["dets"].update(dets)
            if rf_flag[i]:
                g["rf"][str(rf_label[i])] += 1
            if not pd.isna(ts.iat[i]):
                g["times"].append(ts.iat[i])
            s = max(scores)
            if s > g["best"][0]:
                g["best"] = (s, i)

        alerts = []
        for (ent, _, fam), g in groups.items():
            if fam == "Anomalous Traffic" and g["count"] < MIN_ANOMALY_FLOWS:
                continue
            score, i = g["best"]
            row = X.iloc[i]
            devs = deviations(b["flow_baseline"], row)
            reasons = [f"rule {r} ({RULES_BY_NAME[r].technique_id}): {RULES_BY_NAME[r].reason(row, b['thresholds'])}"
                       for r in rule_names if hit_arr[i, rule_names.index(r)]]
            tid, tname = TECHNIQUES.get(fam, (None, None))
            text = [f"{g['count']} flow(s) from {ent} classified as {fam}.",
                    "Detected by: " + ", ".join(sorted(g["dets"])) + "."]
            if reasons:
                text.append("Why (most suspicious flow): " + " | ".join(reasons) + ".")
            if g["rf"]:
                text.append("Random Forest labels: " + ", ".join(f"{k} x{v}" for k, v in g["rf"].most_common()) + ".")
            text.append("Most unusual features vs normal traffic: " + describe(devs) + ".")
            alerts.append(Alert(
                source="network", detector=",".join(sorted(g["dets"])), attack_type=fam,
                severity=severity(fam, g["count"]), entity=ent, count=g["count"], score=round(float(score), 3),
                event_time=(min(g["times"]).isoformat() if g["times"] else _now_iso()),
                explanation=" ".join(text), technique_id=tid, technique_name=tname,
                details={"top_features": devs, "rf_labels": dict(g["rf"]),
                         "sample_flow": {f: float(row[f]) for f in FEATURES}}))
        return alerts

    # --------------------------------------------------------------- auth
    def analyze_auth_lines(self, lines: list[str], year: int | None = None) -> list[Alert]:
        b = self.b
        events = parse_auth_lines(lines, year)
        alerts: list[Alert] = []
        w = build_windows(events)
        if len(w):
            hits = run_auth_rules(w)
            iso_flag = predict_anomaly(b["auth_model"], w[AUTH_FEATURES]).astype(bool)
            iso_score = anomaly_score(b["auth_model"], w[AUTH_FEATURES])
            for pos in range(len(w)):
                row = w.iloc[pos]
                devs = deviations(b["auth_baseline"], row)
                matched = [r for r in AUTH_RULES if hits.iat[pos, list(hits.columns).index(r.name)]]
                base_details = {"top_features": devs, "window_features": {f: float(row[f]) for f in AUTH_FEATURES},
                                "users": row["users"]}
                for r in matched:
                    dets = [f"rule:{r.name}"] + (["isolation_forest"] if iso_flag[pos] else [])
                    cnt = int(row["n_failed"] or row["n_events"])
                    alerts.append(Alert(
                        source="auth", detector=",".join(dets), attack_type=r.attack_type,
                        severity=severity(r.attack_type, cnt), entity=row["src_ip"], count=cnt, score=1.0,
                        event_time=row["window"].isoformat(), technique_id=r.technique_id, technique_name=r.technique_name,
                        explanation=f"{r.reason(row)}. Rule {r.name} ({r.technique_id} {r.technique_name}). "
                                    f"Most unusual features vs normal logins: {describe(devs)}.",
                        details=base_details))
                if iso_flag[pos] and not matched:
                    cnt = int(row["n_events"])
                    alerts.append(Alert(
                        source="auth", detector="isolation_forest", attack_type="Anomalous Auth Activity",
                        severity=severity("Anomalous Auth Activity", cnt), entity=row["src_ip"], count=cnt,
                        score=round(float(iso_score[pos]), 3), event_time=row["window"].isoformat(),
                        explanation=f"Login activity from {row['src_ip']} deviates from normal patterns "
                                    f"(no specific rule matched). Most unusual features: {describe(devs)}.",
                        details=base_details))
        sudo = events[events["event"] == "sudo"]
        for _, row in sudo.iterrows():
            if is_sudo_shell(row):
                alerts.append(Alert(
                    source="auth", detector="rule:sudo_shell", attack_type="Sudo Shell", severity="low",
                    entity=str(row["user"]), count=1, score=1.0, event_time=row["timestamp"].isoformat(),
                    technique_id="T1548.003", technique_name="Sudo and Sudo Caching",
                    explanation=f"User {row['user']} opened a root shell via sudo ({row['command']}). "
                                "Interactive root shells bypass per-command auditing.",
                    details={"command": row["command"]}))
        return alerts

"""Train and evaluate every detector, then save one model bundle.

    python train.py                                  # synthetic network + auth data (pipeline test)
    python train.py --data data/CIC-IDS2017/         # real network results
    python train.py --auth-log /var/log/auth.log     # train auth model on your own normal logs
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from sklearn.model_selection import train_test_split

from threatlens import config
from threatlens.auth import (AUTH_FEATURES, build_windows, make_synthetic_auth, parse_auth_lines,
                             run_auth_rules)
from threatlens.data import BENIGN, FEATURES, LABEL_COL, load_cic_ids, make_synthetic
from threatlens.evaluate import binary_metrics, detection_rate_by_attack
from threatlens.ml import predict_anomaly, split_data
from threatlens.rules import run_rules
from threatlens.training import fit_auth, fit_network, save_bundle


def table(title, results):
    print(f"\n{title}\n{'detector':<18}{'precision':>10}{'recall':>9}{'FPR':>9}{'F1':>8}")
    for name, m in results.items():
        print(f"{name:<18}{m['precision']:>10.3f}{m['recall']:>9.3f}{m['false_positive_rate']:>9.4f}{m['f1']:>8.3f}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="synthetic", help="'synthetic' or CIC-IDS2017 CSV / folder")
    ap.add_argument("--auth-log", default="synthetic", help="'synthetic' or path to an auth.log file")
    ap.add_argument("--contamination", type=float, default=0.01)
    ap.add_argument("--out", default=str(config.MODEL_PATH))
    args = ap.parse_args()
    report: dict = {"network_data": args.data, "auth_data": args.auth_log}

    # ---------------- network ----------------
    df = make_synthetic() if args.data == "synthetic" else load_cic_ids(args.data)
    print(f"[network] {len(df):,} flows, {df['is_attack'].mean():.1%} attacks")
    print(df[LABEL_COL].value_counts().to_string())
    train, test = split_data(df)
    test = test.reset_index(drop=True)
    net = fit_network(train, args.contamination)

    y_rules = run_rules(test, net["thresholds"]).any(axis=1).astype(int).to_numpy()
    y_iso = predict_anomaly(net["iso"], test[FEATURES])
    y_rf = (net["rf"].predict(test[FEATURES]) != BENIGN).astype(int)
    preds = {"rules": y_rules, "isolation_forest": y_iso, "random_forest": y_rf}
    net_res = {k: binary_metrics(test["is_attack"], p) for k, p in preds.items()}
    table("NETWORK detection (held-out test set)", net_res)
    by_attack = detection_rate_by_attack(test, preds)
    print("\nDetection rate by attack type:\n", by_attack.round(3).to_string())
    report["network"] = {"overall": net_res, "by_attack": by_attack.round(4).to_dict(orient="index")}
    bundle = dict(net)

    # ---------------- auth -------------------
    if args.auth_log == "synthetic":
        lines, attackers = make_synthetic_auth(days=30, seed=0)
        w = build_windows(parse_auth_lines(lines, year=2026))
        w["is_attack"] = w["src_ip"].isin(attackers).astype(int)
        normal_tr, normal_te = train_test_split(w[w["is_attack"] == 0], test_size=0.3, random_state=42)
        auth = fit_auth(normal_tr)
        test_w = w.loc[list(normal_te.index) + list(w[w["is_attack"] == 1].index)].reset_index(drop=True)
        y_rules_a = run_auth_rules(test_w).drop(columns=["off_hours_login"]).any(axis=1).astype(int)
        y_iso_a = predict_anomaly(auth["auth_model"], test_w[AUTH_FEATURES])
        auth_res = {"rules": binary_metrics(test_w["is_attack"], y_rules_a),
                    "isolation_forest": binary_metrics(test_w["is_attack"], y_iso_a)}
        table(f"AUTH detection ({len(test_w)} windows; attacker IPs: {len(attackers)})", auth_res)
        report["auth"] = auth_res
    else:
        lines = Path(args.auth_log).read_text(errors="ignore").splitlines()
        w = build_windows(parse_auth_lines(lines))
        if w.empty:
            raise SystemExit("No SSH events found in that log.")
        auth = fit_auth(w)
        print(f"\n[auth] trained on {len(w)} windows from your log (assumed mostly normal; no labels, no metrics)")
    bundle.update(auth)

    save_bundle(bundle, args.out)
    Path("results").mkdir(exist_ok=True)
    Path("results/metrics.json").write_text(json.dumps(report, indent=2))
    print(f"\nSaved model bundle -> {args.out} and results/metrics.json")


if __name__ == "__main__":
    main()

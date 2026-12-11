"""Send synthetic traffic + auth logs to a running API so the dashboard has data.

    python scripts/simulate.py --api http://localhost:8000 --key dev-key
"""
import argparse
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from threatlens.auth import make_synthetic_auth  # noqa: E402
from threatlens.data import make_synthetic  # noqa: E402


def post(api, key, path, body):
    r = requests.post(f"{api}{path}", json=body, headers={"X-API-Key": key}, timeout=120)
    r.raise_for_status()
    return r.json()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://localhost:8000")
    ap.add_argument("--key", default="dev-key")
    a = ap.parse_args()

    flows = make_synthetic(n_benign=4000, n_attack_each=500, seed=7)   # different seed than training
    flows = flows.drop(columns=["Label", "is_attack"])
    for i in range(0, len(flows), 2000):
        chunk = json.loads(flows.iloc[i:i + 2000].to_json(orient="records"))
        res = post(a.api, a.key, "/analyze/flows", {"flows": chunk})
        print(f"flows {i}-{i + len(chunk)}: {res['alerts_created']} alerts")

    lines, _ = make_synthetic_auth(days=5, seed=7, start=(datetime.now() - timedelta(days=5)).replace(hour=0, minute=0, second=0, microsecond=0))
    res = post(a.api, a.key, "/analyze/auth", {"lines": lines})
    print(f"auth log ({len(lines)} lines): {res['alerts_created']} alerts")


if __name__ == "__main__":
    main()

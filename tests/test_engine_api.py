import json

import pytest
from fastapi.testclient import TestClient

from threatlens.api import create_app
from threatlens.auth import make_synthetic_auth
from threatlens.data import make_synthetic
from threatlens.store import AlertStore

H = {"X-API-Key": "secret"}


@pytest.fixture()
def client(engine, tmp_path):
    return TestClient(create_app(engine, AlertStore(tmp_path / "t.db"), api_key="secret"))


def _flows():
    df = make_synthetic(n_benign=1500, n_attack_each=150, seed=5).drop(columns=["Label", "is_attack"])
    return json.loads(df.to_json(orient="records"))


def test_flow_alerts_are_explained(engine):
    import pandas as pd
    alerts = engine.analyze_flows(pd.DataFrame(_flows()))
    types = {a.attack_type for a in alerts}
    assert {"Port Scan", "Brute Force", "DoS/DDoS"} <= types
    scan = next(a for a in alerts if a.attack_type == "Port Scan")
    assert scan.entity.startswith("203.0.113.") and scan.technique_id == "T1046"
    assert "Most unusual features" in scan.explanation and scan.details["top_features"]


def test_auth_alerts(engine):
    lines, attackers = make_synthetic_auth(days=3, seed=9)
    alerts = engine.analyze_auth_lines(lines, year=2026)
    by_ip = {a.entity: a.attack_type for a in alerts if a.entity in attackers}
    assert by_ip["203.0.113.99"] == "Possible Account Compromise" or any(
        a.attack_type == "Possible Account Compromise" and a.entity == "203.0.113.99" for a in alerts)
    assert any(a.attack_type == "SSH Brute Force" and a.entity == "203.0.113.9" for a in alerts)
    assert all(a.explanation for a in alerts)


def test_api_requires_key(client):
    assert client.get("/alerts").status_code == 401
    assert client.get("/alerts", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/health").status_code == 200


def test_api_end_to_end(client):
    r = client.post("/analyze/flows", json={"flows": _flows()}, headers=H)
    assert r.status_code == 200 and r.json()["alerts_created"] > 0
    lines, _ = make_synthetic_auth(days=3, seed=9)
    r2 = client.post("/analyze/auth", json={"lines": lines, "year": 2026}, headers=H)
    assert r2.json()["alerts_created"] > 0
    alerts = client.get("/alerts", headers=H, params={"severity": "critical"}).json()
    assert alerts and all(a["severity"] == "critical" for a in alerts)
    one = client.get(f"/alerts/{alerts[0]['id']}", headers=H).json()
    assert one["explanation"] and isinstance(one["details"], dict)
    stats = client.get("/stats", headers=H).json()
    assert stats["total"] > 0 and stats["by_source"].keys() >= {"network", "auth"}
    assert client.get("/alerts/99999", headers=H).status_code == 404


def test_api_rejects_bad_flows(client):
    r = client.post("/analyze/flows", json={"flows": [{"foo": 1}]}, headers=H)
    assert r.status_code == 400

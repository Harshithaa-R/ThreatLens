"""FastAPI backend: ingest data, run detection, store and serve alerts."""
from __future__ import annotations

import secrets
from typing import Any

import pandas as pd
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from . import config
from .detector import DetectionEngine
from .store import AlertStore


class FlowBatch(BaseModel):
    flows: list[dict[str, Any]] = Field(max_length=20000)


class AuthBatch(BaseModel):
    lines: list[str] = Field(max_length=100000)
    year: int | None = None


def create_app(engine: DetectionEngine | None = None, store: AlertStore | None = None,
               api_key: str | None = None) -> FastAPI:
    app = FastAPI(title="ThreatLens API", version="1.0")
    key = api_key or config.API_KEY
    state = {"engine": engine, "store": store}

    def get_engine() -> DetectionEngine:
        if state["engine"] is None:
            if not config.MODEL_PATH.exists():
                raise HTTPException(503, f"Model not found at {config.MODEL_PATH}. Run: python train.py")
            state["engine"] = DetectionEngine.load(config.MODEL_PATH)
        return state["engine"]

    def get_store() -> AlertStore:
        if state["store"] is None:
            state["store"] = AlertStore(config.DB_PATH)
        return state["store"]

    def require_key(x_api_key: str | None = Header(default=None)):
        if not x_api_key or not secrets.compare_digest(x_api_key, key):
            raise HTTPException(401, "Invalid or missing X-API-Key")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/analyze/flows", dependencies=[Depends(require_key)])
    def analyze_flows(batch: FlowBatch, eng: DetectionEngine = Depends(get_engine), st: AlertStore = Depends(get_store)):
        try:
            alerts = eng.analyze_flows(pd.DataFrame(batch.flows))
        except ValueError as e:
            raise HTTPException(400, str(e))
        saved = st.add(alerts)
        return {"flows_analyzed": len(batch.flows), "alerts_created": len(saved), "alerts": saved}

    @app.post("/analyze/auth", dependencies=[Depends(require_key)])
    def analyze_auth(batch: AuthBatch, eng: DetectionEngine = Depends(get_engine), st: AlertStore = Depends(get_store)):
        saved = st.add(eng.analyze_auth_lines(batch.lines, batch.year))
        return {"lines_analyzed": len(batch.lines), "alerts_created": len(saved), "alerts": saved}

    @app.get("/alerts", dependencies=[Depends(require_key)])
    def list_alerts(limit: int = Query(200, ge=1, le=5000), severity: str | None = None,
                    source: str | None = None, attack_type: str | None = None, st: AlertStore = Depends(get_store)):
        return st.list(limit, severity, source, attack_type)

    @app.get("/alerts/{alert_id}", dependencies=[Depends(require_key)])
    def get_alert(alert_id: int, st: AlertStore = Depends(get_store)):
        a = st.get(alert_id)
        if not a:
            raise HTTPException(404, "Alert not found")
        return a

    @app.get("/stats", dependencies=[Depends(require_key)])
    def stats(st: AlertStore = Depends(get_store)):
        return st.stats()

    return app


app = create_app()

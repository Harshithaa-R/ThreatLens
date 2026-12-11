"""SQLite alert storage."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from .alerts import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, event_time TEXT, source TEXT, detector TEXT,
  attack_type TEXT, technique_id TEXT, technique_name TEXT, severity TEXT, score REAL, entity TEXT,
  count INTEGER, explanation TEXT, details TEXT);
CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(event_time);
"""
COLS = ["id", "created_at", "event_time", "source", "detector", "attack_type", "technique_id", "technique_name",
        "severity", "score", "entity", "count", "explanation", "details"]


class AlertStore:
    def __init__(self, path):
        self.path = str(path)
        with closing(self._conn()) as c:
            c.executescript(SCHEMA)

    def _conn(self):
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        return c

    @staticmethod
    def _row(r) -> dict:
        d = dict(r)
        d["details"] = json.loads(d["details"] or "{}")
        return d

    def add(self, alerts: list[Alert]) -> list[dict]:
        now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0).isoformat()
        out = []
        with closing(self._conn()) as c:
            for a in alerts:
                cur = c.execute(
                    "INSERT INTO alerts (created_at,event_time,source,detector,attack_type,technique_id,technique_name,"
                    "severity,score,entity,count,explanation,details) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (now, a.event_time, a.source, a.detector, a.attack_type, a.technique_id, a.technique_name,
                     a.severity, a.score, a.entity, a.count, a.explanation, json.dumps(a.details)))
                a.id = cur.lastrowid
                out.append(a.to_dict())
            c.commit()
        return out

    def list(self, limit=200, severity=None, source=None, attack_type=None) -> list[dict]:
        q, args = "SELECT * FROM alerts WHERE 1=1", []
        for col, val in (("severity", severity), ("source", source), ("attack_type", attack_type)):
            if val:
                q += f" AND {col}=?"; args.append(val)
        q += " ORDER BY event_time DESC, id DESC LIMIT ?"; args.append(limit)
        with closing(self._conn()) as c:
            return [self._row(r) for r in c.execute(q, args)]

    def get(self, alert_id: int) -> dict | None:
        with closing(self._conn()) as c:
            r = c.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return self._row(r) if r else None

    def stats(self) -> dict:
        with closing(self._conn()) as c:
            one = lambda q: c.execute(q).fetchone()[0]
            grp = lambda col: {r[0]: r[1] for r in c.execute(f"SELECT {col}, COUNT(*) FROM alerts GROUP BY {col}")}
            top = [dict(r) for r in c.execute(
                "SELECT entity, COUNT(*) AS alerts, SUM(count) AS events, MAX(severity) AS max_severity "
                "FROM alerts GROUP BY entity ORDER BY events DESC LIMIT 10")]
            timeline = [dict(r) for r in c.execute(
                "SELECT strftime('%Y-%m-%d %H:00', event_time) AS hour, COUNT(*) AS count FROM alerts "
                "WHERE event_time IS NOT NULL GROUP BY hour ORDER BY hour")]
            return {"total": one("SELECT COUNT(*) FROM alerts"), "by_severity": grp("severity"),
                    "by_type": grp("attack_type"), "by_source": grp("source"),
                    "top_entities": top, "timeline": timeline}

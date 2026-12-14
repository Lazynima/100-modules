"""Local SQLite scan history and drift/regression tracking across runs."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Dict, Any, List, Optional


class ScanHistoryDB:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp INTEGER NOT NULL,
                    target TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    grade TEXT NOT NULL,
                    total_findings INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL,
                    high_count INTEGER NOT NULL,
                    medium_count INTEGER NOT NULL,
                    low_count INTEGER NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    elapsed_ms INTEGER NOT NULL,
                    fingerprints_json TEXT NOT NULL
                )
            """)
            conn.commit()

    def record_scan(self, report: Dict[str, Any]) -> Dict[str, Any]:
        """Store scan summary & fingerprints and compute delta vs previous scan of same target."""
        s = report["summary"]
        sev = s["severity_counts"]
        current_fps = [f["fingerprint"] for f in report.get("findings", [])]
        current_set = set(current_fps)

        previous = self.get_latest_for_target(report["target"])
        drift = {
            "has_previous": False,
            "score_delta": 0,
            "new_findings": 0,
            "resolved_findings": 0,
        }
        if previous:
            prev_set = set(previous["fingerprints"])
            drift = {
                "has_previous": True,
                "score_delta": s["score"] - previous["score"],
                "new_findings": len(current_set - prev_set),
                "resolved_findings": len(prev_set - current_set),
            }

        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    timestamp, target, score, grade, total_findings,
                    critical_count, high_count, medium_count, low_count,
                    files_scanned, elapsed_ms, fingerprints_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(report["timestamp"]),
                    str(report["target"]),
                    int(s["score"]),
                    str(s["grade"]),
                    int(s["total_findings"]),
                    int(sev["CRITICAL"]),
                    int(sev["HIGH"]),
                    int(sev["MEDIUM"]),
                    int(sev["LOW"]),
                    int(s["files_scanned"]),
                    int(s["elapsed_ms"]),
                    json.dumps(current_fps),
                ),
            )
            scan_id = cur.lastrowid
            conn.commit()

        return {"scan_id": scan_id, "drift": drift}

    def get_latest_for_target(self, target: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1",
                (target,),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["fingerprints"] = json.loads(d.pop("fingerprints_json"))
        return d

    def list_scans(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, target, score, grade, total_findings,
                       critical_count, high_count, medium_count, low_count,
                       files_scanned, elapsed_ms
                FROM scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(200, int(limit))),),
            ).fetchall()
        return [dict(r) for r in rows]

    def clear_history(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans")
            conn.commit()
            return cur.rowcount

"""SQLite persistence layer using strictly parameterized queries."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from supplychainguard.models import ScanRecord, ScanSummary


class ScanStore:
    """Thread-safe SQLite store for scan summaries and full cryptographic/SBOM records."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        # check_same_thread=False is safe here because every public method opens
        # its own short-lived connection; we never share a connection across threads.
        # timeout=15 gives concurrent writers up to 15 s to wait for a WAL write lock
        # before raising OperationalError, preventing silent data loss under load.
        conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            # WAL mode allows concurrent reads alongside a single writer and avoids
            # the full-database lock that causes "database is locked" under async load.
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    project_name TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    ecosystem TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    overall_risk_score REAL NOT NULL,
                    policy_status TEXT NOT NULL,
                    attestation_verified INTEGER NOT NULL,
                    summary_json TEXT NOT NULL,
                    record_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC)"
            )
            conn.commit()

    def save_scan(self, record: ScanRecord) -> None:
        s = record.summary
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, project_name, filename, ecosystem, created_at,
                    overall_risk_score, policy_status, attestation_verified,
                    summary_json, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    s.scan_id,
                    s.project_name,
                    s.filename,
                    s.ecosystem.value,
                    s.created_at,
                    s.overall_risk_score,
                    s.policy_status.value,
                    1 if s.attestation_verified else 0,
                    s.model_dump_json(),
                    record.model_dump_json(),
                ),
            )
            conn.commit()

    def list_scans(self, limit: int = 50) -> list[ScanSummary]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT summary_json FROM scans ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [ScanSummary.model_validate_json(row["summary_json"]) for row in rows]

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT record_json FROM scans WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
        if row is None:
            return None
        return ScanRecord.model_validate_json(row["record_json"])

    def delete_scan(self, scan_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
            conn.commit()
            return cur.rowcount > 0

    def clear_all(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans")
            conn.commit()
            return cur.rowcount

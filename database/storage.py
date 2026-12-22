"""SQLite persistence layer for BountyRadar deduplication and run history."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from database.models import ProgramRecord, utc_now_iso

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS programs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key TEXT NOT NULL UNIQUE,
    domain TEXT NOT NULL,
    company_name TEXT NOT NULL DEFAULT '',
    program_url TEXT NOT NULL,
    classification TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'low',
    confidence_score REAL NOT NULL DEFAULT 0.0,
    security_contact TEXT NOT NULL DEFAULT '',
    scope_summary TEXT NOT NULL DEFAULT '',
    scope_items_json TEXT NOT NULL DEFAULT '[]',
    reward_summary TEXT NOT NULL DEFAULT '',
    severity_table_json TEXT NOT NULL DEFAULT '[]',
    third_party_platform TEXT NOT NULL DEFAULT '',
    third_party_url TEXT NOT NULL DEFAULT '',
    announcement_url TEXT NOT NULL DEFAULT '',
    evidence_launch_date TEXT NOT NULL DEFAULT '',
    launch_date_source TEXT NOT NULL DEFAULT 'unknown',
    launch_evidence_text TEXT NOT NULL DEFAULT '',
    is_genuinely_new INTEGER NOT NULL DEFAULT 0,
    newness_confidence TEXT NOT NULL DEFAULT 'low',
    evidence_urls_json TEXT NOT NULL DEFAULT '[]',
    reasons_json TEXT NOT NULL DEFAULT '[]',
    source TEXT NOT NULL DEFAULT '',
    content_fingerprint TEXT NOT NULL DEFAULT '',
    first_discovered_at TEXT NOT NULL,
    last_checked_at TEXT NOT NULL,
    alerted_at TEXT NOT NULL DEFAULT '',
    alerted_classification TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_programs_domain ON programs(domain);
CREATE INDEX IF NOT EXISTS idx_programs_url ON programs(program_url);
CREATE INDEX IF NOT EXISTS idx_programs_fingerprint ON programs(content_fingerprint);
CREATE INDEX IF NOT EXISTS idx_programs_classification ON programs(classification);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    candidates_found INTEGER NOT NULL DEFAULT 0,
    verified_count INTEGER NOT NULL DEFAULT 0,
    new_records INTEGER NOT NULL DEFAULT 0,
    upgraded_records INTEGER NOT NULL DEFAULT 0,
    alerts_sent INTEGER NOT NULL DEFAULT 0,
    dry_run INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}'
);
"""


def _row_to_record(row: sqlite3.Row) -> ProgramRecord:
    return ProgramRecord(
        id=row["id"],
        dedup_key=row["dedup_key"],
        domain=row["domain"],
        company_name=row["company_name"],
        program_url=row["program_url"],
        classification=row["classification"],
        confidence=row["confidence"],
        confidence_score=float(row["confidence_score"]),
        security_contact=row["security_contact"],
        scope_summary=row["scope_summary"],
        scope_items=json.loads(row["scope_items_json"] or "[]"),
        reward_summary=row["reward_summary"],
        severity_table=json.loads(row["severity_table_json"] or "[]"),
        third_party_platform=row["third_party_platform"],
        third_party_url=row["third_party_url"],
        announcement_url=row["announcement_url"],
        evidence_launch_date=row["evidence_launch_date"],
        launch_date_source=row["launch_date_source"],
        launch_evidence_text=row["launch_evidence_text"],
        is_genuinely_new=bool(row["is_genuinely_new"]),
        newness_confidence=row["newness_confidence"],
        evidence_urls=json.loads(row["evidence_urls_json"] or "[]"),
        reasons=json.loads(row["reasons_json"] or "[]"),
        source=row["source"],
        content_fingerprint=row["content_fingerprint"],
        first_discovered_at=row["first_discovered_at"],
        last_checked_at=row["last_checked_at"],
        alerted_at=row["alerted_at"],
        alerted_classification=row["alerted_classification"],
    )


class Storage:
    """Thin SQLite wrapper providing deterministic persistence across scheduled runs."""

    def __init__(self, db_path: str | Path = "data/bountyradar.db") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA_SQL)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Storage:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get_by_dedup_key(self, dedup_key: str) -> ProgramRecord | None:
        row = self.conn.execute("SELECT * FROM programs WHERE dedup_key = ?", (dedup_key,)).fetchone()
        return _row_to_record(row) if row else None

    def get_by_url(self, program_url: str) -> ProgramRecord | None:
        row = self.conn.execute("SELECT * FROM programs WHERE program_url = ?", (program_url,)).fetchone()
        return _row_to_record(row) if row else None

    def get_by_fingerprint(self, fingerprint: str) -> ProgramRecord | None:
        if not fingerprint:
            return None
        row = self.conn.execute(
            "SELECT * FROM programs WHERE content_fingerprint = ? LIMIT 1",
            (fingerprint,),
        ).fetchone()
        return _row_to_record(row) if row else None

    def insert(self, record: ProgramRecord) -> int:
        now = utc_now_iso()
        if not record.first_discovered_at:
            record.first_discovered_at = now
        record.last_checked_at = now
        cur = self.conn.execute(
            """
            INSERT INTO programs (
                dedup_key, domain, company_name, program_url, classification,
                confidence, confidence_score, security_contact, scope_summary,
                scope_items_json, reward_summary, severity_table_json,
                third_party_platform, third_party_url, announcement_url,
                evidence_launch_date, launch_date_source, launch_evidence_text,
                is_genuinely_new, newness_confidence, evidence_urls_json,
                reasons_json, source, content_fingerprint,
                first_discovered_at, last_checked_at, alerted_at, alerted_classification
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                record.dedup_key,
                record.domain,
                record.company_name,
                record.program_url,
                record.classification,
                record.confidence,
                record.confidence_score,
                record.security_contact,
                record.scope_summary,
                json.dumps(record.scope_items),
                record.reward_summary,
                json.dumps(record.severity_table),
                record.third_party_platform,
                record.third_party_url,
                record.announcement_url,
                record.evidence_launch_date,
                record.launch_date_source,
                record.launch_evidence_text,
                int(record.is_genuinely_new),
                record.newness_confidence,
                json.dumps(record.evidence_urls),
                json.dumps(record.reasons),
                record.source,
                record.content_fingerprint,
                record.first_discovered_at,
                record.last_checked_at,
                record.alerted_at,
                record.alerted_classification,
            ),
        )
        self.conn.commit()
        record.id = int(cur.lastrowid)
        return record.id

    def update_existing(self, existing: ProgramRecord, updated: ProgramRecord) -> None:
        """Update record metadata while preserving first_discovered_at and alert history."""
        merged_evidence = list(dict.fromkeys([*existing.evidence_urls, *updated.evidence_urls]))
        now = utc_now_iso()
        self.conn.execute(
            """
            UPDATE programs SET
                company_name = ?,
                program_url = ?,
                classification = ?,
                confidence = ?,
                confidence_score = ?,
                security_contact = ?,
                scope_summary = ?,
                scope_items_json = ?,
                reward_summary = ?,
                severity_table_json = ?,
                third_party_platform = ?,
                third_party_url = ?,
                announcement_url = ?,
                evidence_launch_date = ?,
                launch_date_source = ?,
                launch_evidence_text = ?,
                is_genuinely_new = ?,
                newness_confidence = ?,
                evidence_urls_json = ?,
                reasons_json = ?,
                content_fingerprint = ?,
                last_checked_at = ?
            WHERE id = ?
            """,
            (
                updated.company_name or existing.company_name,
                updated.program_url or existing.program_url,
                updated.classification,
                updated.confidence,
                updated.confidence_score,
                updated.security_contact or existing.security_contact,
                updated.scope_summary or existing.scope_summary,
                json.dumps(updated.scope_items or existing.scope_items),
                updated.reward_summary or existing.reward_summary,
                json.dumps(updated.severity_table or existing.severity_table),
                updated.third_party_platform or existing.third_party_platform,
                updated.third_party_url or existing.third_party_url,
                updated.announcement_url or existing.announcement_url,
                updated.evidence_launch_date or existing.evidence_launch_date,
                updated.launch_date_source if updated.evidence_launch_date else existing.launch_date_source,
                updated.launch_evidence_text if updated.evidence_launch_date else existing.launch_evidence_text,
                int(updated.is_genuinely_new or existing.is_genuinely_new),
                updated.newness_confidence if updated.evidence_launch_date else existing.newness_confidence,
                json.dumps(merged_evidence),
                json.dumps(updated.reasons),
                updated.content_fingerprint or existing.content_fingerprint,
                now,
                existing.id,
            ),
        )
        self.conn.commit()

    def mark_alerted(self, dedup_key: str, classification: str) -> None:
        now = utc_now_iso()
        self.conn.execute(
            "UPDATE programs SET alerted_at = ?, alerted_classification = ? WHERE dedup_key = ?",
            (now, classification, dedup_key),
        )
        self.conn.commit()

    def record_run(
        self,
        *,
        started_at: str,
        finished_at: str,
        candidates_found: int,
        verified_count: int,
        new_records: int,
        upgraded_records: int,
        alerts_sent: int,
        dry_run: bool,
        summary: dict[str, Any],
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO runs (
                started_at, finished_at, candidates_found, verified_count,
                new_records, upgraded_records, alerts_sent, dry_run, summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                started_at,
                finished_at,
                candidates_found,
                verified_count,
                new_records,
                upgraded_records,
                alerts_sent,
                int(dry_run),
                json.dumps(summary),
            ),
        )
        self.conn.commit()

    def list_programs(self, classification: str | None = None, limit: int = 100) -> list[ProgramRecord]:
        if classification:
            rows = self.conn.execute(
                "SELECT * FROM programs WHERE classification = ? ORDER BY first_discovered_at DESC LIMIT ?",
                (classification, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM programs ORDER BY first_discovered_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_row_to_record(r) for r in rows]

    def stats(self) -> dict[str, int]:
        rows = self.conn.execute(
            "SELECT classification, COUNT(*) AS cnt FROM programs GROUP BY classification"
        ).fetchall()
        return {row["classification"]: int(row["cnt"]) for row in rows}

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import config

def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(config.DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

@contextmanager
def db_session():
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    with db_session() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS assessments (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            target TEXT NOT NULL,
            normalized_host TEXT NOT NULL,
            normalized_url TEXT,
            target_type TEXT NOT NULL,
            scan_profile TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            stage_message TEXT DEFAULT '',
            progress INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            findings_count INTEGER DEFAULT 0,
            critical_count INTEGER DEFAULT 0,
            high_count INTEGER DEFAULT 0,
            medium_count INTEGER DEFAULT 0,
            low_count INTEGER DEFAULT 0,
            info_count INTEGER DEFAULT 0,
            security_score INTEGER DEFAULT 100,
            scanner_info TEXT DEFAULT '{}',
            error_message TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            source_scanner TEXT NOT NULL,
            check_id TEXT DEFAULT '',
            cve_id TEXT DEFAULT '',
            original_severity TEXT NOT NULL,
            sentra_priority TEXT NOT NULL,
            priority_score INTEGER DEFAULT 50,
            priority_reason TEXT DEFAULT '',
            host TEXT NOT NULL,
            port TEXT DEFAULT '',
            protocol TEXT DEFAULT 'tcp',
            service TEXT DEFAULT '',
            evidence TEXT DEFAULT '',
            raw_output TEXT DEFAULT '',
            remediation TEXT DEFAULT '',
            confidence REAL DEFAULT 1.0,
            evidence_status TEXT DEFAULT 'Supported',
            review_status TEXT DEFAULT 'Open',
            created_at TEXT NOT NULL,
            FOREIGN KEY(assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS ai_analyses (
            id TEXT PRIMARY KEY,
            finding_id TEXT UNIQUE NOT NULL,
            explanation TEXT NOT NULL,
            impact TEXT NOT NULL,
            reason_for_priority TEXT DEFAULT '',
            remediation TEXT NOT NULL,
            verification_guidance TEXT DEFAULT '',
            confidence REAL DEFAULT 0.5,
            next_action TEXT DEFAULT 'REVIEW',
            model_used TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(original_severity);
        CREATE INDEX IF NOT EXISTS idx_findings_priority ON findings(sentra_priority);
        CREATE INDEX IF NOT EXISTS idx_ai_finding ON ai_analyses(finding_id);
        """)

# Helper queries
def create_assessment(data: Dict[str, Any]) -> str:
    with db_session() as conn:
        conn.execute("""
            INSERT INTO assessments (
                id, name, target, normalized_host, normalized_url, target_type,
                scan_profile, status, stage_message, progress, created_at, started_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data["id"], data["name"], data["target"], data["normalized_host"],
            data.get("normalized_url"), data["target_type"], data["scan_profile"],
            data.get("status", "queued"), data.get("stage_message", "Assessment queued"),
            data.get("progress", 0), data["created_at"], data.get("started_at")
        ))
    return data["id"]

def update_assessment_status(
    assessment_id: str,
    status: str,
    progress: int,
    stage_message: str,
    error_message: str = "",
    scanner_info: Optional[Dict] = None
):
    now = datetime.now(timezone.utc).isoformat()
    with db_session() as conn:
        params: list[Any] = [status, progress, stage_message, error_message]
        sql = "UPDATE assessments SET status = ?, progress = ?, stage_message = ?, error_message = ?"
        if status in ("completed", "failed", "partial"):
            sql += ", completed_at = ?"
            params.append(now)
        if scanner_info is not None:
            sql += ", scanner_info = ?"
            params.append(json.dumps(scanner_info))
        sql += " WHERE id = ?"
        params.append(assessment_id)
        conn.execute(sql, params)

def insert_findings(findings: List[Dict[str, Any]]):
    if not findings:
        return
    with db_session() as conn:
        for f in findings:
            conn.execute("""
                INSERT INTO findings (
                    id, assessment_id, title, description, source_scanner, check_id,
                    cve_id, original_severity, sentra_priority, priority_score,
                    priority_reason, host, port, protocol, service, evidence,
                    raw_output, remediation, confidence, evidence_status, review_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                f["id"], f["assessment_id"], f["title"], f.get("description", ""),
                f["source_scanner"], f.get("check_id", ""), f.get("cve_id", ""),
                f["original_severity"], f["sentra_priority"], f.get("priority_score", 50),
                f.get("priority_reason", ""), f["host"], f.get("port", ""),
                f.get("protocol", "tcp"), f.get("service", ""), f.get("evidence", ""),
                f.get("raw_output", ""), f.get("remediation", ""), f.get("confidence", 1.0),
                f.get("evidence_status", "Supported"), f.get("review_status", "Open"),
                f["created_at"]
            ))

def update_assessment_summary(assessment_id: str, counts: Dict[str, int], score: int):
    with db_session() as conn:
        conn.execute("""
            UPDATE assessments SET
                findings_count = ?,
                critical_count = ?,
                high_count = ?,
                medium_count = ?,
                low_count = ?,
                info_count = ?,
                security_score = ?
            WHERE id = ?
        """, (
            counts.get("total", 0),
            counts.get("Critical", 0),
            counts.get("High", 0),
            counts.get("Medium", 0),
            counts.get("Low", 0),
            counts.get("Informational", 0),
            score,
            assessment_id
        ))

def get_assessment(assessment_id: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        return dict(row) if row else None

def list_assessments() -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute("SELECT * FROM assessments ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

def _nest_ai_analysis(row: dict) -> dict:
    """Lift flat LEFT JOIN AI columns into a nested ai_analysis dict (or None)."""
    d = dict(row)
    explanation = d.pop("explanation", None)
    impact = d.pop("impact", None)
    ai_reason_for_priority = d.pop("ai_reason_for_priority", None)
    ai_remediation = d.pop("ai_remediation", None)
    verification_guidance = d.pop("verification_guidance", None)
    next_action = d.pop("next_action", None)
    ai_confidence = d.pop("ai_confidence", None)
    model_used = d.pop("model_used", None)
    ai_id = d.pop("ai_id", None)
    ai_created_at = d.pop("ai_created_at", None)

    if explanation is not None:
        d["ai_analysis"] = {
            "id": ai_id or "",
            "finding_id": d["id"],
            "explanation": explanation,
            "impact": impact or "",
            "reason_for_priority": ai_reason_for_priority or d.get("priority_reason", ""),
            "remediation": ai_remediation or "",
            "verification_guidance": verification_guidance or "",
            "confidence": ai_confidence if ai_confidence is not None else 0.8,
            "next_action": next_action or "REVIEW",
            "model_used": model_used or "",
            "created_at": ai_created_at or "",
        }
        d["ai_analysis_status"] = "completed"
    else:
        d["ai_analysis"] = None
        d["ai_analysis_status"] = "pending"
    return d

def get_findings_for_assessment(assessment_id: str) -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute("""
            SELECT f.*,
                   a.id as ai_id, a.explanation, a.impact,
                   a.reason_for_priority as ai_reason_for_priority,
                   a.remediation as ai_remediation,
                   a.verification_guidance, a.next_action,
                   a.confidence as ai_confidence,
                   a.model_used, a.created_at as ai_created_at
            FROM findings f
            LEFT JOIN ai_analyses a ON a.finding_id = f.id
            WHERE f.assessment_id = ?
            ORDER BY f.priority_score DESC, f.created_at DESC
        """, (assessment_id,)).fetchall()
        return [_nest_ai_analysis(dict(r)) for r in rows]

def get_all_findings() -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute("""
            SELECT f.*,
                   a.id as ai_id, a.explanation, a.impact,
                   a.reason_for_priority as ai_reason_for_priority,
                   a.remediation as ai_remediation,
                   a.verification_guidance, a.next_action,
                   a.confidence as ai_confidence,
                   a.model_used, a.created_at as ai_created_at
            FROM findings f
            LEFT JOIN ai_analyses a ON a.finding_id = f.id
            ORDER BY f.priority_score DESC, f.created_at DESC
        """).fetchall()
        return [_nest_ai_analysis(dict(r)) for r in rows]

def get_finding(finding_id: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        row = conn.execute("""
            SELECT f.*,
                   a.id as ai_id, a.explanation, a.impact,
                   a.reason_for_priority as ai_reason_for_priority,
                   a.remediation as ai_remediation,
                   a.verification_guidance, a.next_action,
                   a.confidence as ai_confidence,
                   a.model_used, a.created_at as ai_created_at
            FROM findings f
            LEFT JOIN ai_analyses a ON a.finding_id = f.id
            WHERE f.id = ?
        """, (finding_id,)).fetchone()
        return _nest_ai_analysis(dict(row)) if row else None

def insert_ai_analysis(data: Dict[str, Any]):
    with db_session() as conn:
        conn.execute("""
            INSERT OR REPLACE INTO ai_analyses (
                id, finding_id, explanation, impact, reason_for_priority,
                remediation, verification_guidance, confidence, next_action,
                model_used, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data["id"], data["finding_id"], data["explanation"], data["impact"],
            data.get("reason_for_priority", ""), data["remediation"],
            data.get("verification_guidance", ""), data.get("confidence", 0.5),
            data.get("next_action", "REVIEW"), data.get("model_used", config.GEMINI_MODEL),
            data["created_at"]
        ))

def update_finding_review(finding_id: str, review_status: str):
    with db_session() as conn:
        conn.execute("UPDATE findings SET review_status = ? WHERE id = ?", (review_status, finding_id))

def delete_assessment(assessment_id: str) -> bool:
    with db_session() as conn:
        res = conn.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
        return res.rowcount > 0

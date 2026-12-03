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
            error_message TEXT DEFAULT '',
            activity_logs TEXT DEFAULT '[]'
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
            next_action TEXT DEFAULT 'REQUEST_HUMAN_REVIEW',
            decision TEXT DEFAULT 'REQUEST_HUMAN_REVIEW',
            evidence_sufficient INTEGER DEFAULT 1,
            missing_information TEXT DEFAULT '',
            human_review_needed INTEGER DEFAULT 1,
            can_resolve_from_existing_evidence INTEGER DEFAULT 0,
            remediation_ready INTEGER DEFAULT 1,
            model_used TEXT DEFAULT '',
            evidence_hash TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS ai_decision_history (
            id TEXT PRIMARY KEY,
            finding_id TEXT NOT NULL,
            evidence_reviewed TEXT NOT NULL,
            decision TEXT NOT NULL,
            decision_reason TEXT NOT NULL,
            additional_info_required TEXT DEFAULT '',
            final_recommendation TEXT NOT NULL,
            iteration INTEGER DEFAULT 1,
            is_reassessment INTEGER DEFAULT 0,
            model_used TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
        CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(original_severity);
        CREATE INDEX IF NOT EXISTS idx_findings_priority ON findings(sentra_priority);
        CREATE INDEX IF NOT EXISTS idx_ai_finding ON ai_analyses(finding_id);
        CREATE INDEX IF NOT EXISTS idx_decision_finding ON ai_decision_history(finding_id);
        """)
        # Safe schema migrations for existing SQLite databases
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(assessments)").fetchall()}
        if "activity_logs" not in cols:
            conn.execute("ALTER TABLE assessments ADD COLUMN activity_logs TEXT DEFAULT '[]'")
        ai_cols = {row["name"] for row in conn.execute("PRAGMA table_info(ai_analyses)").fetchall()}
        migrations = [
            ("evidence_hash", "TEXT DEFAULT ''"),
            ("decision", "TEXT DEFAULT 'REQUEST_HUMAN_REVIEW'"),
            ("evidence_sufficient", "INTEGER DEFAULT 1"),
            ("missing_information", "TEXT DEFAULT ''"),
            ("human_review_needed", "INTEGER DEFAULT 1"),
            ("can_resolve_from_existing_evidence", "INTEGER DEFAULT 0"),
            ("remediation_ready", "INTEGER DEFAULT 1"),
        ]
        for col_name, col_def in migrations:
            if col_name not in ai_cols:
                conn.execute(f"ALTER TABLE ai_analyses ADD COLUMN {col_name} {col_def}")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_evidence_hash ON ai_analyses(evidence_hash)")

# Helper queries
def create_assessment(data: Dict[str, Any]) -> str:
    initial_logs = json.dumps([{
        "timestamp": data["created_at"],
        "message": data.get("stage_message", "Assessment initialized and queued"),
    }])
    with db_session() as conn:
        conn.execute("""
            INSERT INTO assessments (
                id, name, target, normalized_host, normalized_url, target_type,
                scan_profile, status, stage_message, progress, created_at, started_at, activity_logs
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data["id"], data["name"], data["target"], data["normalized_host"],
            data.get("normalized_url"), data["target_type"], data["scan_profile"],
            data.get("status", "queued"), data.get("stage_message", "Assessment queued"),
            data.get("progress", 0), data["created_at"], data.get("started_at"), initial_logs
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
        row = conn.execute("SELECT activity_logs FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        logs: List[Dict[str, str]] = []
        if row and row["activity_logs"]:
            try:
                logs = json.loads(row["activity_logs"])
            except Exception:
                logs = []
        if stage_message:
            if stage_message.startswith("Analyzing findings with AI") and logs and logs[0].get("message", "").startswith("Analyzing findings with AI"):
                logs[0] = {"timestamp": now, "message": stage_message}
            elif not logs or logs[0].get("message") != stage_message:
                logs.insert(0, {"timestamp": now, "message": stage_message})
        logs = logs[:25]

        params: list[Any] = [status, progress, stage_message, error_message, json.dumps(logs)]
        sql = "UPDATE assessments SET status = ?, progress = ?, stage_message = ?, error_message = ?, activity_logs = ?"
        if status in ("completed", "failed", "partial", "cancelled"):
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

def _format_assessment_row(row: sqlite3.Row, conn: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
    d = dict(row)
    raw_logs = d.get("activity_logs") or "[]"
    try:
        d["activity_logs"] = json.loads(raw_logs) if isinstance(raw_logs, str) else list(raw_logs)
    except Exception:
        d["activity_logs"] = []
    if conn is not None:
        cnt = conn.execute(
            """
            SELECT COUNT(*) FROM ai_analyses a
            JOIN findings f ON f.id = a.finding_id
            WHERE f.assessment_id = ?
            """,
            (d["id"],),
        ).fetchone()[0]
        d["ai_analyzed_count"] = int(cnt)
    else:
        d["ai_analyzed_count"] = 0
    return d

def get_assessment(assessment_id: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        return _format_assessment_row(row, conn) if row else None

def list_assessments() -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute("SELECT * FROM assessments ORDER BY created_at DESC").fetchall()
        return [_format_assessment_row(r, conn) for r in rows]

def _nest_ai_analysis(row: dict) -> dict:
    """Lift flat LEFT JOIN AI columns into a nested ai_analysis dict (or None)."""
    d = dict(row)
    explanation = d.pop("explanation", None)
    impact = d.pop("impact", None)
    ai_reason_for_priority = d.pop("ai_reason_for_priority", None)
    ai_remediation = d.pop("ai_remediation", None)
    verification_guidance = d.pop("verification_guidance", None)
    next_action = d.pop("next_action", None)
    decision = d.pop("ai_decision", None)
    evidence_sufficient = d.pop("ai_evidence_sufficient", None)
    missing_information = d.pop("ai_missing_information", None)
    human_review_needed = d.pop("ai_human_review_needed", None)
    can_resolve = d.pop("ai_can_resolve", None)
    remediation_ready = d.pop("ai_remediation_ready", None)
    ai_confidence = d.pop("ai_confidence", None)
    model_used = d.pop("model_used", None)
    ai_id = d.pop("ai_id", None)
    ai_created_at = d.pop("ai_created_at", None)

    if explanation is not None:
        resolved_decision = decision or next_action or "REQUEST_HUMAN_REVIEW"
        d["ai_analysis"] = {
            "id": ai_id or "",
            "finding_id": d["id"],
            "explanation": explanation,
            "impact": impact or "",
            "reason_for_priority": ai_reason_for_priority or d.get("priority_reason", ""),
            "remediation": ai_remediation or "",
            "verification_guidance": verification_guidance or "",
            "confidence": ai_confidence if ai_confidence is not None else 0.8,
            "next_action": next_action or resolved_decision,
            "decision": resolved_decision,
            "evidence_sufficient": bool(evidence_sufficient) if evidence_sufficient is not None else True,
            "missing_information": missing_information or "",
            "human_review_needed": bool(human_review_needed) if human_review_needed is not None else True,
            "can_resolve_from_existing_evidence": bool(can_resolve) if can_resolve is not None else False,
            "remediation_ready": bool(remediation_ready) if remediation_ready is not None else True,
            "model_used": model_used or "",
            "created_at": ai_created_at or "",
        }
        d["ai_analysis_status"] = "completed"
    else:
        d["ai_analysis"] = None
        d["ai_analysis_status"] = "pending"
    return d

def _ai_select_cols() -> str:
    return """
        a.id as ai_id, a.explanation, a.impact,
        a.reason_for_priority as ai_reason_for_priority,
        a.remediation as ai_remediation,
        a.verification_guidance, a.next_action,
        a.decision as ai_decision,
        a.evidence_sufficient as ai_evidence_sufficient,
        a.missing_information as ai_missing_information,
        a.human_review_needed as ai_human_review_needed,
        a.can_resolve_from_existing_evidence as ai_can_resolve,
        a.remediation_ready as ai_remediation_ready,
        a.confidence as ai_confidence,
        a.model_used, a.created_at as ai_created_at
    """

def get_findings_for_assessment(assessment_id: str) -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute(f"""
            SELECT f.*, {_ai_select_cols()}
            FROM findings f
            LEFT JOIN ai_analyses a ON a.finding_id = f.id
            WHERE f.assessment_id = ?
            ORDER BY f.priority_score DESC, f.created_at DESC
        """, (assessment_id,)).fetchall()
        return [_nest_ai_analysis(dict(r)) for r in rows]

def get_all_findings() -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute(f"""
            SELECT f.*, {_ai_select_cols()}
            FROM findings f
            LEFT JOIN ai_analyses a ON a.finding_id = f.id
            ORDER BY f.priority_score DESC, f.created_at DESC
        """).fetchall()
        return [_nest_ai_analysis(dict(r)) for r in rows]

def get_finding(finding_id: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        row = conn.execute(f"""
            SELECT f.*, {_ai_select_cols()}
            FROM findings f
            LEFT JOIN ai_analyses a ON a.finding_id = f.id
            WHERE f.id = ?
        """, (finding_id,)).fetchone()
        return _nest_ai_analysis(dict(row)) if row else None

def find_cached_ai_analysis(evidence_hash: str) -> Optional[Dict[str, Any]]:
    """Look up a previously stored real Gemini AI analysis matching the same finding fingerprint."""
    if not evidence_hash:
        return None
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT * FROM ai_analyses
            WHERE evidence_hash = ?
              AND model_used != ''
              AND model_used != 'sentra-deterministic-engine'
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (evidence_hash,),
        ).fetchone()
        return dict(row) if row else None

def insert_ai_analysis(data: Dict[str, Any]):
    decision = data.get("decision") or data.get("next_action") or "REQUEST_HUMAN_REVIEW"
    with db_session() as conn:
        conn.execute("""
            INSERT OR REPLACE INTO ai_analyses (
                id, finding_id, explanation, impact, reason_for_priority,
                remediation, verification_guidance, confidence, next_action,
                decision, evidence_sufficient, missing_information,
                human_review_needed, can_resolve_from_existing_evidence,
                remediation_ready, model_used, evidence_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            data["id"], data["finding_id"], data["explanation"], data["impact"],
            data.get("reason_for_priority", ""), data["remediation"],
            data.get("verification_guidance", ""), data.get("confidence", 0.5),
            data.get("next_action", decision), decision,
            1 if data.get("evidence_sufficient", True) else 0,
            data.get("missing_information", ""),
            1 if data.get("human_review_needed", True) else 0,
            1 if data.get("can_resolve_from_existing_evidence", False) else 0,
            1 if data.get("remediation_ready", True) else 0,
            data.get("model_used", config.GEMINI_MODEL),
            data.get("evidence_hash", ""), data["created_at"]
        ))

def insert_ai_decision_history(entry: Dict[str, Any]):
    with db_session() as conn:
        conn.execute("""
            INSERT INTO ai_decision_history (
                id, finding_id, evidence_reviewed, decision, decision_reason,
                additional_info_required, final_recommendation, iteration,
                is_reassessment, model_used, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            entry["id"], entry["finding_id"], entry["evidence_reviewed"],
            entry["decision"], entry["decision_reason"],
            entry.get("additional_info_required", ""),
            entry["final_recommendation"], int(entry.get("iteration", 1)),
            1 if entry.get("is_reassessment", False) else 0,
            entry.get("model_used", ""), entry["created_at"]
        ))

def get_decision_history(finding_id: str) -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute(
            "SELECT * FROM ai_decision_history WHERE finding_id = ? ORDER BY iteration ASC, created_at ASC",
            (finding_id,),
        ).fetchall()
        return [dict(r) for r in rows]

def count_reassessments(finding_id: str) -> int:
    with db_session() as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM ai_decision_history WHERE finding_id = ? AND is_reassessment = 1",
            (finding_id,),
        ).fetchone()
        return int(row[0]) if row else 0

def get_related_findings_evidence(assessment_id: str, host: str, exclude_finding_id: str, limit: int = 5) -> List[Dict[str, Any]]:
    """Retrieve related stored findings from the same assessment or target host (read-only)."""
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT id, title, source_scanner, check_id, port, service, original_severity, evidence, raw_output, created_at
            FROM findings
            WHERE id != ?
              AND (assessment_id = ? OR host = ?)
            ORDER BY CASE WHEN assessment_id = ? THEN 0 ELSE 1 END, created_at DESC
            LIMIT ?
            """,
            (exclude_finding_id, assessment_id, host, assessment_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]

def update_finding_review(finding_id: str, review_status: str):
    with db_session() as conn:
        conn.execute("UPDATE findings SET review_status = ? WHERE id = ?", (review_status, finding_id))

def delete_assessment(assessment_id: str) -> bool:
    with db_session() as conn:
        res = conn.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
        return res.rowcount > 0

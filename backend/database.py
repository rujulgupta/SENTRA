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
            processing_status TEXT DEFAULT 'CLOUD_GENERATED',
            provider_used TEXT DEFAULT '',
            section_metadata TEXT DEFAULT '{}',
            prompt_version TEXT DEFAULT '',
            validation_policy_version TEXT DEFAULT '',
            cloud_corrected INTEGER DEFAULT 0,
            pending_cloud_sections TEXT DEFAULT '[]',
            model_used TEXT DEFAULT '',
            evidence_hash TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY(finding_id) REFERENCES findings(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS ai_metrics_events (
            id TEXT PRIMARY KEY,
            assessment_id TEXT DEFAULT '',
            finding_id TEXT DEFAULT '',
            route TEXT NOT NULL,
            provider TEXT NOT NULL,
            model_used TEXT DEFAULT '',
            cache_hit INTEGER DEFAULT 0,
            local_requests INTEGER DEFAULT 0,
            gemini_requests INTEGER DEFAULT 0,
            cloud_logical_operations INTEGER DEFAULT 0,
            gemini_api_attempts INTEGER DEFAULT 0,
            gemini_successful_requests INTEGER DEFAULT 0,
            gemini_failed_requests INTEGER DEFAULT 0,
            gemini_retry_attempts INTEGER DEFAULT 0,
            gemini_failover_events INTEGER DEFAULT 0,
            gemini_input_tokens INTEGER DEFAULT 0,
            gemini_output_tokens INTEGER DEFAULT 0,
            ollama_prompt_tokens INTEGER DEFAULT 0,
            ollama_eval_tokens INTEGER DEFAULT 0,
            response_time_ms INTEGER DEFAULT 0,
            validation_failures INTEGER DEFAULT 0,
            sections_evaluated INTEGER DEFAULT 0,
            deterministic_sections INTEGER DEFAULT 0,
            local_accepted_sections INTEGER DEFAULT 0,
            cloud_corrected_sections INTEGER DEFAULT 0,
            cloud_generated_sections INTEGER DEFAULT 0,
            cached_reused_sections INTEGER DEFAULT 0,
            pending_analysis INTEGER DEFAULT 0,
            human_review_required INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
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
            ("processing_status", "TEXT DEFAULT 'CLOUD_GENERATED'"),
            ("provider_used", "TEXT DEFAULT ''"),
            ("section_metadata", "TEXT DEFAULT '{}'"),
            ("prompt_version", "TEXT DEFAULT ''"),
            ("validation_policy_version", "TEXT DEFAULT ''"),
            ("cloud_corrected", "INTEGER DEFAULT 0"),
            ("pending_cloud_sections", "TEXT DEFAULT '[]'"),
        ]
        for col_name, col_def in migrations:
            if col_name not in ai_cols:
                conn.execute(f"ALTER TABLE ai_analyses ADD COLUMN {col_name} {col_def}")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ai_evidence_hash ON ai_analyses(evidence_hash)")

        metric_cols = {row["name"] for row in conn.execute("PRAGMA table_info(ai_metrics_events)").fetchall()}
        metric_migrations = [
            ("cloud_logical_operations", "INTEGER DEFAULT 0"),
            ("gemini_api_attempts", "INTEGER DEFAULT 0"),
            ("gemini_successful_requests", "INTEGER DEFAULT 0"),
            ("gemini_failed_requests", "INTEGER DEFAULT 0"),
            ("gemini_retry_attempts", "INTEGER DEFAULT 0"),
            ("gemini_failover_events", "INTEGER DEFAULT 0"),
            ("sections_evaluated", "INTEGER DEFAULT 0"),
            ("deterministic_sections", "INTEGER DEFAULT 0"),
            ("local_accepted_sections", "INTEGER DEFAULT 0"),
            ("cloud_generated_sections", "INTEGER DEFAULT 0"),
            ("cached_reused_sections", "INTEGER DEFAULT 0"),
        ]
        for col_name, col_def in metric_migrations:
            if col_name not in metric_cols:
                conn.execute(f"ALTER TABLE ai_metrics_events ADD COLUMN {col_name} {col_def}")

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
    processing_status = d.pop("ai_processing_status", None)
    provider_used = d.pop("ai_provider_used", None)
    raw_section_meta = d.pop("ai_section_metadata", None)
    prompt_ver = d.pop("ai_prompt_version", None)
    val_ver = d.pop("ai_validation_policy_version", None)
    cloud_corrected = d.pop("ai_cloud_corrected", None)
    raw_pending_sections = d.pop("ai_pending_cloud_sections", None)
    ai_confidence = d.pop("ai_confidence", None)
    model_used = d.pop("model_used", None)
    ai_id = d.pop("ai_id", None)
    ai_created_at = d.pop("ai_created_at", None)

    if explanation is not None:
        resolved_decision = decision or next_action or "REQUEST_HUMAN_REVIEW"
        try:
            section_meta = json.loads(raw_section_meta) if isinstance(raw_section_meta, str) and raw_section_meta else (raw_section_meta or {})
        except Exception:
            section_meta = {}
        try:
            pending_secs = json.loads(raw_pending_sections) if isinstance(raw_pending_sections, str) and raw_pending_sections else (raw_pending_sections or [])
        except Exception:
            pending_secs = []
        inferred_provider = provider_used or ("deterministic" if model_used == "sentra-deterministic-engine" else "gemini")
        inferred_status = processing_status or ("DETERMINISTIC" if inferred_provider == "deterministic" else "CLOUD_GENERATED")
        from engine.prioritizer import classify_finding
        finding_classification = d.get("classification") or classify_finding(d)
        ev_suf_remediation = bool(evidence_sufficient) if evidence_sufficient is not None else True
        ev_suf_confirmation = finding_classification == "Verified Vulnerability"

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
            "evidence_sufficient": ev_suf_remediation,
            "evidence_sufficient_for_remediation": ev_suf_remediation,
            "evidence_sufficient_for_confirmation": ev_suf_confirmation,
            "missing_information": missing_information or "",
            "human_review_needed": bool(human_review_needed) if human_review_needed is not None else True,
            "can_resolve_from_existing_evidence": bool(can_resolve) if can_resolve is not None else False,
            "remediation_ready": bool(remediation_ready) if remediation_ready is not None else True,
            "processing_status": inferred_status,
            "provider_used": inferred_provider,
            "section_metadata": section_meta,
            "prompt_version": prompt_ver or "",
            "validation_policy_version": val_ver or "",
            "cloud_corrected": bool(cloud_corrected) if cloud_corrected is not None else False,
            "pending_cloud_sections": pending_secs,
            "model_used": model_used or "",
            "created_at": ai_created_at or "",
        }
        d["ai_analysis_status"] = "pending_cloud" if inferred_status == "PENDING_CLOUD_REVIEW" else "completed"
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
        a.processing_status as ai_processing_status,
        a.provider_used as ai_provider_used,
        a.section_metadata as ai_section_metadata,
        a.prompt_version as ai_prompt_version,
        a.validation_policy_version as ai_validation_policy_version,
        a.cloud_corrected as ai_cloud_corrected,
        a.pending_cloud_sections as ai_pending_cloud_sections,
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

def find_cached_ai_analysis(
    evidence_hash: str,
    prompt_version: str = "",
    validation_policy_version: str = "",
) -> Optional[Dict[str, Any]]:
    """Look up a compatible cached AI analysis matching evidence, prompt, and validation policy versions."""
    if not evidence_hash:
        return None
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT * FROM ai_analyses
            WHERE evidence_hash = ?
              AND model_used != ''
              AND model_used != 'sentra-deterministic-engine'
              AND processing_status NOT IN ('PENDING_CLOUD_REVIEW', 'UNAVAILABLE')
              AND (? = '' OR prompt_version = ?)
              AND (? = '' OR validation_policy_version = ?)
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (evidence_hash, prompt_version, prompt_version, validation_policy_version, validation_policy_version),
        ).fetchone()
        return dict(row) if row else None

def insert_ai_analysis(data: Dict[str, Any]):
    decision = data.get("decision") or data.get("next_action") or "REQUEST_HUMAN_REVIEW"
    section_meta = data.get("section_metadata", {})
    pending_secs = data.get("pending_cloud_sections", [])
    with db_session() as conn:
        conn.execute("""
            INSERT OR REPLACE INTO ai_analyses (
                id, finding_id, explanation, impact, reason_for_priority,
                remediation, verification_guidance, confidence, next_action,
                decision, evidence_sufficient, missing_information,
                human_review_needed, can_resolve_from_existing_evidence,
                remediation_ready, processing_status, provider_used,
                section_metadata, prompt_version, validation_policy_version,
                cloud_corrected, pending_cloud_sections,
                model_used, evidence_hash, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            data.get("processing_status", "CLOUD_GENERATED"),
            data.get("provider_used", ""),
            json.dumps(section_meta) if not isinstance(section_meta, str) else section_meta,
            data.get("prompt_version", config.PROMPT_VERSION),
            data.get("validation_policy_version", config.VALIDATION_POLICY_VERSION),
            1 if data.get("cloud_corrected", False) else 0,
            json.dumps(pending_secs) if not isinstance(pending_secs, str) else pending_secs,
            data.get("model_used", config.GEMINI_MODEL),
            data.get("evidence_hash", ""), data["created_at"]
        ))

def record_ai_metric(metric: Dict[str, Any]):
    """Persist an actual AI execution metric event in SQLite."""
    attempts = int(metric.get("gemini_api_attempts", metric.get("gemini_requests", 0)))
    logical_ops = int(metric.get("cloud_logical_operations", 1 if attempts > 0 else 0))
    with db_session() as conn:
        conn.execute("""
            INSERT INTO ai_metrics_events (
                id, assessment_id, finding_id, route, provider, model_used,
                cache_hit, local_requests, gemini_requests,
                cloud_logical_operations, gemini_api_attempts,
                gemini_successful_requests, gemini_failed_requests,
                gemini_retry_attempts, gemini_failover_events,
                gemini_input_tokens, gemini_output_tokens,
                ollama_prompt_tokens, ollama_eval_tokens,
                response_time_ms, validation_failures,
                sections_evaluated, deterministic_sections,
                local_accepted_sections, cloud_corrected_sections,
                cloud_generated_sections, cached_reused_sections,
                pending_analysis, human_review_required, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            metric["id"],
            metric.get("assessment_id", ""),
            metric.get("finding_id", ""),
            metric["route"],
            metric["provider"],
            metric.get("model_used", ""),
            int(metric.get("cache_hit", 0)),
            int(metric.get("local_requests", 0)),
            attempts,
            logical_ops,
            attempts,
            int(metric.get("gemini_successful_requests", metric.get("gemini_requests", 0))),
            int(metric.get("gemini_failed_requests", 0)),
            int(metric.get("gemini_retry_attempts", 0)),
            int(metric.get("gemini_failover_events", 0)),
            int(metric.get("gemini_input_tokens", 0)),
            int(metric.get("gemini_output_tokens", 0)),
            int(metric.get("ollama_prompt_tokens", 0)),
            int(metric.get("ollama_eval_tokens", 0)),
            int(metric.get("response_time_ms", 0)),
            int(metric.get("validation_failures", 0)),
            int(metric.get("sections_evaluated", 0)),
            int(metric.get("deterministic_sections", 0)),
            int(metric.get("local_accepted_sections", 0)),
            int(metric.get("cloud_corrected_sections", 0)),
            int(metric.get("cloud_generated_sections", 0)),
            int(metric.get("cached_reused_sections", 0)),
            int(metric.get("pending_analysis", 0)),
            int(metric.get("human_review_required", 1)),
            metric["created_at"],
        ))

def get_ai_metrics_summary() -> Dict[str, Any]:
    """Aggregate actual recorded AI resource utilization metrics from SQLite."""
    with db_session() as conn:
        row = conn.execute("""
            SELECT
                COUNT(*) as total_events,
                COUNT(DISTINCT CASE WHEN finding_id != '' THEN finding_id END) as unique_findings_in_metrics,
                COUNT(DISTINCT CASE WHEN assessment_id != '' THEN assessment_id END) as unique_assessments_tracked,
                SUM(CASE WHEN route = 'deterministic' THEN 1 ELSE 0 END) as deterministic_findings,
                SUM(CASE WHEN route = 'local' THEN 1 ELSE 0 END) as local_findings,
                SUM(CASE WHEN route = 'selective_correction' THEN 1 ELSE 0 END) as cloud_corrected_findings,
                SUM(CASE WHEN route = 'cloud_direct' THEN 1 ELSE 0 END) as full_cloud_findings,
                SUM(cache_hit) as cache_hits,
                SUM(local_requests) as local_requests,
                SUM(CASE WHEN gemini_api_attempts > 0 THEN gemini_api_attempts ELSE gemini_requests END) as gemini_api_attempts,
                SUM(CASE WHEN cloud_logical_operations > 0 THEN cloud_logical_operations WHEN gemini_requests > 0 THEN 1 ELSE 0 END) as cloud_logical_operations,
                SUM(CASE WHEN gemini_successful_requests > 0 THEN gemini_successful_requests WHEN gemini_failed_requests = 0 AND gemini_requests > 0 THEN gemini_requests ELSE 0 END) as gemini_successful_requests,
                SUM(gemini_failed_requests) as gemini_failed_requests,
                SUM(gemini_retry_attempts) as gemini_retry_attempts,
                SUM(gemini_failover_events) as gemini_failover_events,
                SUM(gemini_input_tokens) as gemini_input_tokens,
                SUM(gemini_output_tokens) as gemini_output_tokens,
                SUM(ollama_prompt_tokens) as ollama_prompt_tokens,
                SUM(ollama_eval_tokens) as ollama_eval_tokens,
                AVG(CASE WHEN response_time_ms > 0 THEN response_time_ms END) as avg_response_time_ms,
                SUM(validation_failures) as validation_failures,
                SUM(sections_evaluated) as sections_evaluated,
                SUM(deterministic_sections) as deterministic_sections,
                SUM(local_accepted_sections) as local_accepted_sections,
                SUM(cloud_corrected_sections) as cloud_corrected_sections,
                SUM(cloud_generated_sections) as cloud_generated_sections,
                SUM(cached_reused_sections) as cached_reused_sections,
                SUM(human_review_required) as human_review_required_events
            FROM ai_metrics_events
        """).fetchone()
        pending_count = conn.execute("""
            SELECT COUNT(*) FROM findings f
            LEFT JOIN ai_analyses a ON a.finding_id = f.id
            WHERE a.id IS NULL OR a.processing_status IN ('PENDING_CLOUD_REVIEW', 'UNAVAILABLE')
        """).fetchone()[0]
        total_analyzed = conn.execute("SELECT COUNT(*) FROM ai_analyses").fetchone()[0]
        sec_rows = conn.execute("SELECT processing_status, section_metadata FROM ai_analyses").fetchall()

    stored_sec_total = 0
    stored_det_secs = 0
    stored_local_secs = 0
    stored_corr_secs = 0
    stored_cloud_secs = 0
    stored_cached_secs = 0
    for sr in sec_rows:
        raw_sm = sr["section_metadata"] if sr else None
        proc_st = (sr["processing_status"] or "") if sr else ""
        try:
            sm = json.loads(raw_sm) if isinstance(raw_sm, str) and raw_sm else (raw_sm or {})
        except Exception:
            sm = {}
        if not isinstance(sm, dict):
            continue
        for sec_info in sm.values():
            if not isinstance(sec_info, dict):
                continue
            stored_sec_total += 1
            st = sec_info.get("status", "")
            is_cached = proc_st == "CACHE_HIT" or st == "CACHE_HIT" or bool(sec_info.get("cached", False))
            if is_cached:
                stored_cached_secs += 1
            elif st == "DETERMINISTIC":
                stored_det_secs += 1
            elif st == "LOCAL_ACCEPTED":
                stored_local_secs += 1
            elif st == "CLOUD_CORRECTED" or sec_info.get("cloud_corrected"):
                stored_corr_secs += 1
            elif st == "CLOUD_GENERATED":
                stored_cloud_secs += 1

    d = dict(row) if row else {}
    total_events = int(d.get("total_events") or 0)
    unique_in_metrics = int(d.get("unique_findings_in_metrics") or 0)
    repeated_events = max(0, total_events - unique_in_metrics)

    gemini_attempts = int(d.get("gemini_api_attempts") or 0)
    gemini_failed = int(d.get("gemini_failed_requests") or 0)
    gemini_inp = int(d.get("gemini_input_tokens") or 0)
    gemini_out = int(d.get("gemini_output_tokens") or 0)
    ollama_inp = int(d.get("ollama_prompt_tokens") or 0)
    ollama_out = int(d.get("ollama_eval_tokens") or 0)

    local_secs = stored_local_secs if stored_sec_total > 0 else int(d.get("local_accepted_sections") or 0)
    cloud_corr_secs = stored_corr_secs if stored_sec_total > 0 else int(d.get("cloud_corrected_sections") or 0)
    det_secs = stored_det_secs if stored_sec_total > 0 else int(d.get("deterministic_sections") or 0)
    cloud_gen_secs = stored_cloud_secs if stored_sec_total > 0 else int(d.get("cloud_generated_sections") or 0)
    cached_secs = max(stored_cached_secs, int(d.get("cached_reused_sections") or 0))
    total_secs = stored_sec_total if stored_sec_total > 0 else int(d.get("sections_evaluated") or 0)
    fresh_hybrid_validated_secs = local_secs + cloud_corr_secs

    return {
        "total_findings_analyzed": int(total_analyzed or 0),
        "unique_findings_analyzed": int(total_analyzed or 0),
        "unique_assessments_tracked": int(d.get("unique_assessments_tracked") or 0),
        "total_metric_events": total_events,
        "unique_findings_in_metrics": unique_in_metrics,
        "repeated_processing_events": repeated_events,
        "deterministic_findings": int(d.get("deterministic_findings") or 0),
        "local_completed_findings": int(d.get("local_findings") or 0),
        "cloud_corrected_findings": int(d.get("cloud_corrected_findings") or 0),
        "full_cloud_findings": int(d.get("full_cloud_findings") or 0),
        "cache_hits": int(d.get("cache_hits") or 0),
        "local_requests": int(d.get("local_requests") or 0),
        "gemini_requests": gemini_attempts,
        "cloud_logical_operations": int(d.get("cloud_logical_operations") or 0),
        "gemini_api_attempts": gemini_attempts,
        "gemini_successful_requests": int(d.get("gemini_successful_requests") or 0),
        "gemini_failed_requests": gemini_failed,
        "gemini_retry_attempts": int(d.get("gemini_retry_attempts") or 0),
        "gemini_failover_events": int(d.get("gemini_failover_events") or 0),
        "failed_requests_may_consume_quota": gemini_failed > 0,
        "gemini_input_tokens": gemini_inp,
        "gemini_output_tokens": gemini_out,
        "gemini_total_tokens": gemini_inp + gemini_out,
        "ollama_prompt_tokens": ollama_inp,
        "ollama_eval_tokens": ollama_out,
        "ollama_total_tokens": ollama_inp + ollama_out,
        "avg_response_time_ms": round(float(d.get("avg_response_time_ms") or 0.0), 1),
        "validation_failures": int(d.get("validation_failures") or 0),
        "total_sections_evaluated": total_secs,
        "deterministic_sections": det_secs,
        "fresh_local_accepted_sections": local_secs,
        "local_accepted_sections": local_secs,
        "cloud_corrected_sections": cloud_corr_secs,
        "cloud_generated_sections": cloud_gen_secs,
        "cached_reused_sections": cached_secs,
        "local_section_acceptance_rate": round((local_secs / fresh_hybrid_validated_secs) * 100.0, 1) if fresh_hybrid_validated_secs else 0.0,
        "cloud_section_correction_rate": round((cloud_corr_secs / fresh_hybrid_validated_secs) * 100.0, 1) if fresh_hybrid_validated_secs else 0.0,
        "pending_analyses": int(pending_count or 0),
        "human_review_required": int(d.get("human_review_required_events") or 0),
        "sdk_retry_measurement_note": (
            "HttpRetryOptions(attempts=1) disables hidden SDK retries so each counted attempt reflects one API call; "
            "failed or rate-limited attempts may still consume provider quota even when zero tokens are returned."
        ),
    }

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

def get_related_findings_evidence(
    assessment_id: str,
    host: str,
    exclude_finding_id: str,
    limit: int = 5,
    port: str = "",
) -> List[Dict[str, Any]]:
    """
    Retrieve related stored findings scoped strictly to the same assessment (or exact
    host + port when no assessment_id is provided) so unrelated assessments/ports on the
    same host do not cross-contaminate evidence.
    """
    with db_session() as conn:
        if assessment_id:
            rows = conn.execute(
                """
                SELECT id, assessment_id, host, title, source_scanner, check_id, port, service, original_severity, evidence, raw_output, created_at
                FROM findings
                WHERE id != ?
                  AND assessment_id = ?
                  AND host = ?
                  AND (? = '' OR port = ?)
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (exclude_finding_id, assessment_id, host, port, port, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, assessment_id, host, title, source_scanner, check_id, port, service, original_severity, evidence, raw_output, created_at
                FROM findings
                WHERE id != ?
                  AND host = ?
                  AND (? = '' OR port = ?)
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (exclude_finding_id, host, port, port, limit),
            ).fetchall()
        return [dict(r) for r in rows]

def update_finding_review(finding_id: str, review_status: str):
    with db_session() as conn:
        conn.execute("UPDATE findings SET review_status = ? WHERE id = ?", (review_status, finding_id))

def update_finding_priority(
    finding_id: str,
    sentra_priority: str,
    priority_score: int,
    priority_reason: str,
    confidence: float,
):
    with db_session() as conn:
        conn.execute(
            """
            UPDATE findings
            SET sentra_priority = ?, priority_score = ?, priority_reason = ?, confidence = ?
            WHERE id = ?
            """,
            (sentra_priority, int(priority_score), priority_reason, float(confidence), finding_id),
        )

def delete_assessment(assessment_id: str) -> bool:
    with db_session() as conn:
        conn.execute("DELETE FROM ai_metrics_events WHERE assessment_id = ?", (assessment_id,))
        res = conn.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
        return res.rowcount > 0

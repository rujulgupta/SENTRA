from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

class AssessmentCreateRequest(BaseModel):
    target: str = Field(..., description="Target domain, URL, or IP address")
    name: Optional[str] = Field("", description="Optional custom label for the assessment")
    scan_profile: str = Field("comprehensive", description="Scan profile: 'network', 'web', or 'comprehensive'")
    authorized: bool = Field(..., description="Explicit user confirmation of ownership or testing authorization")
    allow_local: bool = Field(True, description="Allow local lab targets (localhost / 127.0.0.1)")

class AIAnalysisResponse(BaseModel):
    id: str = ""
    finding_id: str = ""
    explanation: str = ""
    impact: str = ""
    reason_for_priority: str = ""
    remediation: str = ""
    verification_guidance: str = ""
    confidence: float = 0.8
    next_action: str = "REVIEW"
    model_used: str = ""
    created_at: str = ""

class FindingResponse(BaseModel):
    id: str
    assessment_id: str
    title: str
    description: Optional[str] = ""
    source_scanner: str
    check_id: Optional[str] = ""
    scanner_template: Optional[str] = ""
    cve_id: Optional[str] = ""
    vulnerability_id: Optional[str] = ""
    original_severity: str
    sentra_priority: str
    priority_score: int
    priority_reason: Optional[str] = ""
    priority_rationale: Optional[str] = ""
    host: str
    affected_host: Optional[str] = ""
    port: Optional[str] = ""
    affected_port: Optional[str] = ""
    protocol: Optional[str] = "tcp"
    service: Optional[str] = ""
    evidence: Optional[str] = ""
    raw_evidence: Optional[str] = ""
    remediation: Optional[str] = ""
    remediation_guidance: Optional[str] = ""
    confidence: float
    evidence_status: str
    confidence_status: Optional[str] = "Supported"
    review_status: str
    classification: Optional[str] = "Potential Vulnerability"
    deployment_context: Optional[str] = "external"
    created_at: str
    ai_analysis_status: Optional[str] = "pending"
    ai_analysis: Optional[AIAnalysisResponse] = None

class AssessmentResponse(BaseModel):
    id: str
    name: str
    target: str
    normalized_host: str
    normalized_url: Optional[str] = None
    target_type: str
    scan_profile: str
    status: str
    stage_message: Optional[str] = ""
    progress: int
    created_at: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    findings_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    security_score: int
    scanner_info: Optional[str] = "{}"
    error_message: Optional[str] = ""
    ai_analyzed_count: int = 0
    activity_logs: List[Dict[str, str]] = Field(default_factory=list)

class ComparisonRequest(BaseModel):
    assessment_id_a: Optional[str] = None
    assessment_id_b: Optional[str] = None
    assessment_1_id: Optional[str] = None
    assessment_2_id: Optional[str] = None

class ReviewUpdateRequest(BaseModel):
    review_status: str
    notes: Optional[str] = ""

class ScannerHealth(BaseModel):
    name: str
    available: bool
    version_or_error: str
    executable_path: Optional[str] = None

class HealthResponse(BaseModel):
    status: str
    ai_configured: bool
    ai_model: str
    scanners: List[ScannerHealth]

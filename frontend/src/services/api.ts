// SENTRA API Client Service
// Directly communicates with the SENTRA FastAPI backend

export interface ScannerHealthItem {
  name: string;
  available: boolean;
  version_or_error: string;
  executable_path: string | null;
}

export interface HealthStatus {
  status: string;
  ai_configured: boolean;
  ai_model: string;
  ai_provider?: string;
  ai_routing_strategy?: string;
  local_ai_available?: boolean;
  local_ai_model?: string;
  local_ai_status?: string;
  cloud_ai_status?: string;
  pending_ai_analyses?: number;
  scanners: ScannerHealthItem[];
}

export interface AIResourceMetrics {
  engine: {
    mode: string;
    routing_strategy: string;
    local_ai_available: boolean;
    local_model: string;
    local_status: string;
    installed_local_models: string[];
    cloud_configured: boolean;
    cloud_model: string;
    cloud_status: string;
  };
  metrics: {
    total_findings_analyzed: number;
    unique_findings_analyzed?: number;
    unique_assessments_tracked?: number;
    total_metric_events: number;
    unique_findings_in_metrics?: number;
    repeated_processing_events?: number;
    deterministic_findings: number;
    local_completed_findings: number;
    cloud_corrected_findings: number;
    full_cloud_findings: number;
    cache_hits: number;
    local_requests: number;
    gemini_requests: number;
    cloud_logical_operations?: number;
    gemini_api_attempts?: number;
    gemini_successful_requests?: number;
    gemini_failed_requests?: number;
    gemini_retry_attempts?: number;
    gemini_failover_events?: number;
    failed_requests_may_consume_quota?: boolean;
    gemini_input_tokens: number;
    gemini_output_tokens: number;
    gemini_total_tokens?: number;
    ollama_prompt_tokens: number;
    ollama_eval_tokens: number;
    ollama_total_tokens?: number;
    avg_response_time_ms: number;
    validation_failures: number;
    total_sections_evaluated?: number;
    deterministic_sections?: number;
    fresh_local_accepted_sections?: number;
    local_accepted_sections?: number;
    cloud_corrected_sections: number;
    cloud_generated_sections?: number;
    cached_reused_sections?: number;
    local_section_acceptance_rate?: number;
    cloud_section_correction_rate?: number;
    pending_analyses: number;
    human_review_required: number;
    sdk_retry_measurement_note?: string;
  };
}

export interface ActivityLog {
  timestamp: string;
  message: string;
}

export interface Assessment {
  id: string;
  name: string;
  target: string;
  normalized_host: string;
  normalized_url: string;
  target_type: "domain" | "ip" | "url" | string;
  scan_profile: "network" | "web" | "comprehensive" | string;
  status: "queued" | "validating" | "scanning_network" | "scanning_web" | "processing" | "analyzing" | "completed" | "failed" | string;
  stage_message: string;
  progress: number;
  findings_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  security_score: number;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  scanner_info?: string;
  error_message?: string;
  ai_analyzed_count?: number;
  activity_logs?: ActivityLog[];
}

export interface AIDecisionHistoryItem {
  id: string;
  finding_id: string;
  evidence_reviewed: string;
  decision: "RECOMMEND_REMEDIATION" | "REVIEW_EXISTING_EVIDENCE" | "REQUEST_HUMAN_REVIEW" | "INSUFFICIENT_EVIDENCE" | string;
  decision_reason: string;
  additional_info_required: string;
  final_recommendation: string;
  iteration: number;
  is_reassessment: number;
  model_used: string;
  created_at: string;
}

export interface AIAnalysis {
  id: string;
  finding_id: string;
  explanation: string;
  impact: string;
  reason_for_priority: string;
  remediation: string;
  verification_guidance: string;
  confidence: number;
  next_action: string;
  decision?: string;
  evidence_sufficient?: boolean;
  evidence_sufficient_for_remediation?: boolean;
  evidence_sufficient_for_confirmation?: boolean;
  missing_information?: string;
  human_review_needed?: boolean;
  can_resolve_from_existing_evidence?: boolean;
  remediation_ready?: boolean;
  processing_status?: string;
  provider_used?: string;
  section_metadata?: Record<string, {
    status: string;
    provider: string;
    model: string;
    cached?: boolean;
    cloud_corrected?: boolean;
    rejection_reason?: string;
    human_review_required?: boolean;
  }>;
  cloud_corrected?: boolean;
  pending_cloud_sections?: string[];
  model_used: string;
  created_at: string;
  trusted_references?: string[];
}

export interface Finding {
  id: string;
  assessment_id: string;
  title: string;
  description: string;
  source_scanner: "nmap" | "nuclei" | "internal" | string;
  scanner_template?: string;
  check_id?: string;
  vulnerability_id?: string | null;
  cve_id?: string | null;
  original_severity: "Critical" | "High" | "Medium" | "Low" | "Informational" | string;
  sentra_priority: "Critical" | "High" | "Medium" | "Low" | "Informational" | string;
  priority_score: number;
  priority_rationale?: string;
  priority_reason?: string;
  affected_host?: string;
  host?: string;
  affected_port?: string | null;
  port?: string | null;
  service?: string | null;
  affected_url?: string | null;
  raw_evidence?: string;
  evidence?: string;
  remediation_guidance?: string | null;
  remediation?: string | null;
  ai_analysis_status?: "pending" | "completed" | "failed" | string;
  confidence_status?: "Supported" | "Needs Verification" | "Inconclusive" | string;
  evidence_status?: string;
  references_json?: string;
  references?: string[];
  review_status?: string;
  classification?: "Informational Observation" | "Potential Vulnerability" | "Verified Vulnerability" | string;
  deployment_context?: "local" | "private" | "external" | string;
  detection_timestamp?: string;
  created_at: string;
  ai_analysis?: AIAnalysis | null;
  decision_history?: AIDecisionHistoryItem[];
  reassessment_count?: number;
  max_reassessments?: number;
}

export interface ComparisonItem {
  id: string;
  title: string;
  scanner: string;
  affected_asset: string;
  severity_in_1?: string;
  severity_in_2?: string;
  priority_in_1?: string;
  priority_in_2?: string;
  evidence_summary: string;
  verification_status: string;
  status_reason: string;
}

export interface AssessmentComparison {
  target: string;
  assessment_1: {
    id: string;
    name: string;
    date: string;
    profile: string;
    findings_count: number;
    security_score: number;
  };
  assessment_2: {
    id: string;
    name: string;
    date: string;
    profile: string;
    findings_count: number;
    security_score: number;
  };
  coverage_compatible: boolean;
  coverage_note: string;
  still_observed: ComparisonItem[];
  newly_observed: ComparisonItem[];
  no_longer_observed: ComparisonItem[];
  summary: {
    still_observed_count: number;
    newly_observed_count: number;
    no_longer_observed_count: number;
    remediation_verifiable: number;
    verification_required: number;
  };
}

export interface OverviewStats {
  total_assessments: number;
  total_findings: number;
  severity_distribution: {
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
    Informational: number;
  };
  unique_targets_count: number;
  recent_assessments: Assessment[];
  attention_findings: Finding[];
  score_methodology?: string;
}

const API_BASE = "/api";

async function request<T>(endpoint: string, options?: RequestInit): Promise<T> {
  const url = `${API_BASE}${endpoint.startsWith("/") ? endpoint : `/${endpoint}`}`;
  const res = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      ...options?.headers,
    },
    ...options,
  });

  if (!res.ok) {
    let errorDetail = `Request failed with status ${res.status}`;
    try {
      const data = await res.json();
      if (data.detail) {
        errorDetail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
      }
    } catch {
      // response wasn't JSON
    }
    throw new Error(errorDetail);
  }

  return res.json() as Promise<T>;
}

export const api = {
  // Health & AI Engine Metrics
  getHealth: () => request<HealthStatus>("/health"),
  getAIMetrics: () => request<AIResourceMetrics>("/ai/metrics"),

  // Stats
  getStatsOverview: () => request<OverviewStats>("/stats/overview"),

  // Assessments
  createAssessment: (data: {
    target: string;
    name?: string;
    scan_profile: "network" | "web" | "comprehensive";
    authorized: boolean;
  }) =>
    request<Assessment>("/assessments", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  getAssessments: (params?: { target?: string; status?: string; limit?: number }) => {
    const q = new URLSearchParams();
    if (params?.target) q.append("target", params.target);
    if (params?.status) q.append("status", params.status);
    if (params?.limit) q.append("limit", params.limit.toString());
    const queryStr = q.toString() ? `?${q.toString()}` : "";
    return request<Assessment[]>(`/assessments${queryStr}`);
  },

  getAssessment: (id: string) => request<Assessment>(`/assessments/${id}`),

  cancelAssessment: (id: string) =>
    request<Assessment>(`/assessments/${id}/cancel`, {
      method: "POST",
    }),

  getAssessmentStatus: (id: string) =>
    request<{
      id: string;
      status: string;
      stage_message: string;
      progress: number;
      findings_count: number;
      activity_logs: ActivityLog[];
      completed_at: string | null;
      error_message: string;
    }>(`/assessments/${id}/status`),

  getAssessmentFindings: (id: string) => request<Finding[]>(`/assessments/${id}/findings`),

  // Findings
  getFindings: (params?: {
    assessment_id?: string;
    severity?: string;
    priority?: string;
    limit?: number;
  }) => {
    const q = new URLSearchParams();
    if (params?.assessment_id) q.append("assessment_id", params.assessment_id);
    if (params?.severity) q.append("severity", params.severity);
    if (params?.priority) q.append("priority", params.priority);
    if (params?.limit) q.append("limit", params.limit.toString());
    const queryStr = q.toString() ? `?${q.toString()}` : "";
    return request<Finding[]>(`/findings${queryStr}`);
  },

  getFinding: (id: string) => request<Finding>(`/findings/${id}`),

  analyzeFinding: (id: string, force = false) =>
    request<{
      finding_id: string;
      status: string;
      analysis: AIAnalysis;
      decision_history?: AIDecisionHistoryItem[];
      reassessment_count?: number;
      max_reassessments?: number;
    }>(
      `/findings/${id}/analyze${force ? "?force=true" : ""}`,
      { method: "POST" }
    ),

  reassessFinding: (id: string, additionalContext: string, useExistingEvidence = true) =>
    request<{
      finding_id: string;
      status: string;
      analysis: AIAnalysis;
      decision_history: AIDecisionHistoryItem[];
      reassessment_count: number;
      max_reassessments: number;
    }>(`/findings/${id}/reassess`, {
      method: "POST",
      body: JSON.stringify({
        additional_context: additionalContext,
        use_existing_evidence: useExistingEvidence,
      }),
    }),

  retryPendingAI: (assessmentId: string) =>
    request<{
      assessment_id: string;
      status: string;
      analyzed_count: number;
      pending_count: number;
      message: string;
    }>(`/assessments/${assessmentId}/analyze-pending`, {
      method: "POST",
    }),

  updateFindingReview: (id: string, reviewStatus: string, notes?: string) =>
    request<{ status: string; finding_id: string; review_status: string }>(`/findings/${id}/review`, {
      method: "PATCH",
      body: JSON.stringify({ review_status: reviewStatus, notes: notes || "" }),
    }),

  // Comparison
  compareAssessments: (assessment1Id: string, assessment2Id: string) =>
    request<AssessmentComparison>("/assessments/compare", {
      method: "POST",
      body: JSON.stringify({ assessment_1_id: assessment1Id, assessment_2_id: assessment2Id }),
    }),

  // Reports
  getReportPdfUrl: (assessmentId: string) => `${API_BASE}/assessments/${assessmentId}/report`,
};

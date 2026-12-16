export interface Investigation {
  id: string;
  name: string;
  description?: string;
  category: string;
  status: 'ACTIVE' | 'ARCHIVED' | 'CLOSED';
  created_at: string;
  updated_at: string;
  event_count?: number;
  evidence_count?: number;
}

export interface EvidenceFile {
  id: string;
  investigation_id: string;
  original_filename: string;
  stored_filename: string;
  file_size: number;
  sha256_hash: string;
  collection_timestamp: string;
  upload_timestamp: string;
  source_system: string;
  source_category: string;
  file_format: string;
  processing_status: string;
  timezone_hint?: string;
}

export interface EvidenceUploadSummary {
  evidence_id: string;
  job_id?: string;
  filename: string;
  file_size: number;
  sha256: string;
  detected_format: string;
  records_processed: number;
  parsed_ok: number;
  parsed_partial: number;
  parsed_failed: number;
  missing_timestamps: number;
  reference_year?: number | null;
  clock_skew_seconds?: number;
  status?: string;
}

export interface ProcessingJobStatus {
  job_id: string;
  evidence_id: string;
  investigation_id: string;
  filename: string;
  file_size: number;
  sha256: string;
  detected_format: string;
  status: string;
  total_records: number;
  parsed_ok: number;
  parsed_partial: number;
  parsed_failed: number;
  missing_timestamps: number;
  started_at: string;
  completed_at?: string | null;
  errors: string[];
}

export interface EventTag {
  id: string;
  event_id: string;
  investigation_id: string;
  tag: string;
  created_by: string;
  created_at: string;
}

export interface EventAnnotation {
  id: string;
  event_id: string;
  investigation_id: string;
  note: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface SavedTimelineView {
  id: string;
  investigation_id: string;
  name: string;
  filters: EventQueryFilters;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface EventQueryFilters {
  search?: string;
  ip?: string;
  username?: string;
  severity?: string;
  category?: string;
  tag?: string;
  sort_asc?: boolean;
}

export interface Event {
  id: string;
  investigation_id: string;
  evidence_id: string;
  source_system: string;
  original_timestamp?: string;
  normalized_timestamp?: string;
  timestamp_status: string;
  event_type: string;
  event_category: string;
  ai_category?: string | null;
  ai_confidence?: number | null;
  anomaly_score?: number | null;
  detection_outcome?: string | null;
  detection_explanation?: string | null;
  username?: string;
  source_ip?: string;
  dest_ip?: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'INFO';
  description: string;
  raw_record: string;
  parsing_status: string;
  extra_fields?: Record<string, unknown>;
  tags?: string[];
  annotation_count?: number;
  annotations?: EventAnnotation[];
}

export interface IntegrityVerification {
  id: string;
  evidence_id: string;
  verified_at: string;
  original_hash: string;
  recalculated_hash: string;
  result: 'MATCH' | 'MISMATCH' | 'ERROR';
  notes?: string;
}

export interface DetectionAlert {
  id: string;
  investigation_id: string;
  detector_name: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  explanation: string;
  event_ids: string[];
  ip_addresses: string[];
  usernames: string[];
  created_at: string;
  alert_type: string;
  duration_seconds?: number | null;
  anomalous_event_ids?: string[];
  supporting_event_ids?: string[];
  event_count?: number;
  supporting_event_count?: number;
  source_count?: number;
  chain_score?: number | null;
  peak_anomaly?: number | null;
  confidence?: number | null;
  evidence_quality?: string | null;
  severity_explanation?: string | null;
}

export interface ProcessingJob {
  id: string;
  evidence_id: string;
  investigation_id: string;
  started_at: string;
  completed_at?: string;
  status: string;
  total_records: number;
  parsed_ok: number;
  parsed_partial: number;
  parsed_failed: number;
  missing_timestamps: number;
}

export interface TriageMeasurement {
  id: string;
  investigation_id: string;
  method: 'MANUAL' | 'VIGILANCE';
  scenario: string;
  start_time: string;
  end_time?: string;
  duration_seconds?: number;
  events_identified: number;
  records_processed: number;
  expected_findings?: number;
  true_positives?: number;
  false_positives?: number;
  false_negatives?: number;
  precision?: number | null;
  recall?: number | null;
  f1_score?: number | null;
  notes?: string;
}

export interface DashboardStats {
  total_investigations: number;
  active_investigations?: number;
  total_evidence_files: number;
  total_events: number;
  total_alerts?: number;
  critical_alerts?: number;
  avg_triage_time_saved_percent?: number;
  parsed_ok: number;
  parsed_failed: number;
  integrity_verified: number;
  suspicious_events: number;
  recent_investigations: Investigation[];
  recent_alerts?: DetectionAlert[];
  recent_evidence: EvidenceFile[];
  events_by_severity: Array<{ severity: string; count: number }>;
  events_by_category: Array<{ category: string; count: number }>;
  events_over_time: Array<{ date: string; count: number }>;
}

export interface ProcessingSummary {
  total_files: number;
  total_records: number;
  parsed_ok: number;
  parsed_partial: number;
  parsed_failed: number;
  missing_timestamps: number;
  jobs?: ProcessingJob[];
  total_evidence_files?: number;
  total_events?: number;
  status_counts?: Record<string, number>;
  timestamp_status_counts?: Record<string, number>;
  severity_counts?: Record<string, number>;
  category_counts?: Record<string, number>;
}

export interface DemoScenario {
  id: string;
  name: string;
  description: string;
  difficulty: string;
  source_types: string[];
  file_count: number;
  expected_findings?: string[];
}

export type ReportFormat = 'PDF' | 'CSV' | 'JSON' | string;
export type ReportType = 'full' | 'executive' | 'technical' | 'integrity' | 'timeline' | string;
export type ReportConclusionStatus =
  | 'INCONCLUSIVE'
  | 'SUSPICIOUS_ACTIVITY_OBSERVED'
  | 'EVIDENCE_SUPPORTS_CONFIRMED_INCIDENT'
  | string;

export interface ReportItem {
  id?: string;
  investigation_id: string;
  filename?: string;
  format: ReportFormat;
  file_size?: number;
  generated_at: string;
  download_url?: string;
  report_type?: ReportType;
  version?: string;
  document_sha256?: string;
  warnings?: string[];
}

export interface ReportGeneratePayload {
  format: string;
  report_type?: ReportType;
  include_raw_events?: boolean;
  include_alerts?: boolean;
  include_evidence_inventory?: boolean;
  max_events?: number;
  max_alerts?: number;
  investigator_notes?: string;
  conclusion_status?: ReportConclusionStatus;
}

export interface ReportPreviewStats {
  total_events?: number;
  timeline_sample_count?: number;
  parsing_status_counts?: Record<string, number>;
  timestamp_status_counts?: Record<string, number>;
  severity_counts?: Record<string, number>;
  [key: string]: unknown;
}

export interface ReportPreviewResponse {
  investigation_id: string;
  report_type: ReportType;
  generated_at: string;
  version: string;
  data: Record<string, unknown>;
  warnings: string[];
  stats: ReportPreviewStats;
}

export interface ReportReviewPayload {
  investigator_notes?: string;
  conclusion_status?: ReportConclusionStatus;
  reviewed_by?: string;
}

export interface ReportMetadataResponse {
  id: string;
  report_id: string;
  report_type: ReportType;
  version?: string;
  document_sha256?: string;
  warnings: string[];
  investigator_notes?: string;
  conclusion_status?: ReportConclusionStatus;
  reviewed_by?: string;
  reviewed_at?: string;
  created_at: string;
}

export interface TriageEstimateBreakdown {
  phase: string;
  seconds: number;
  detail: string;
}

export interface HumanTriageEstimate {
  available: boolean;
  estimated_seconds: number;
  estimated_minutes: number;
  records: number;
  sources: number;
  findings: number;
  complexity: 'LOW' | 'MEDIUM' | 'HIGH';
  confidence: 'LOW' | 'MEDIUM' | 'HIGH';
  breakdown: TriageEstimateBreakdown[];
  assumptions: string[];
  method: string;
}

export interface TriageComparisonData {
  scenario: string;
  investigation_id: string;
  manual_duration_seconds?: number;
  vigilance_duration_seconds?: number;
  vigilance_processing_seconds?: number;
  vigilance_analysis_seconds?: number;
  time_saved_seconds?: number;
  speedup_factor?: number;
  efficiency_gain_percent?: number;
  manual_events_identified?: number;
  vigilance_events_identified?: number;
  manual_is_estimated?: boolean;
  vigilance_is_estimated?: boolean;
  manual_source?: string;
  vigilance_source?: string;
  measurement_scope?: string;
  manual_precision?: number | null;
  manual_recall?: number | null;
  manual_f1_score?: number | null;
  vigilance_precision?: number | null;
  vigilance_recall?: number | null;
  vigilance_f1_score?: number | null;
  estimation_method?: string;
}

export interface LiveSource {
  id: string;
  investigation_id: string;
  name: string;
  source_path: string;
  mode: 'TAIL' | 'REPLAY' | 'PUSH';
  format_hint?: string | null;
  timezone_hint?: string | null;
  reference_year?: number | null;
  clock_skew_seconds?: number;
  poll_seconds: number;
  batch_lines: number;
  status: string;
  offset: number;
  replay_index: number;
  batches_sealed: number;
  events_ingested: number;
  last_error?: string | null;
  last_seen_at?: string | null;
  created_at: string;
}

export interface LiveWorkerStatus {
  running: boolean;
  active_sources: number;
  poll_seconds: number;
  source_root: string;
}



export interface RTMStatus {
  enabled: boolean;
  running: boolean;
  last_check_at?: string | null;
  files_checked: number;
  mismatches: Array<{
    evidence_id: string;
    filename: string;
    hash_status: string;
    manifest_status: string;
    source_trust?: string;
  }>;
  duration_seconds?: number | null;
  interval_seconds: number;
}

export interface AlertParameterRegistry {
  version: string;
  event: {
    model: string;
    risk_formula: string;
    risk_weights: Record<string, number>;
    confidence_floor: number;
    outcome_thresholds: Record<string, number>;
    severity_rules: Record<string, string | number>;
    normal_prior_multiplier: number;
    inputs: string[];
    outcomes: Record<string, string>;
  };
  chain: {
    model: string;
    event_risk_formula: string;
    event_risk_weights: Record<string, number>;
    chain_risk_formula: string;
    score_weights: Record<string, number>;
    minimum_alert_score: number;
    severity_thresholds: Record<string, number>;
    flagging: Record<string, number>;
    linking: Record<string, string | number | boolean>;
    suppression: Record<string, string | number>;
  };
  runtime: Record<string, string | number>;
  data_sources: Record<string, string>;
  caveats: string[];
}

export interface AIModelStatus {
  enabled: boolean;
  ready: boolean;
  model: string;
  training_samples: number;
  categories: string[];
  override_enabled: boolean;
  min_confidence: number;
  detector_ready: boolean;
  detector_model: string;
  detector_threshold: number;
  detector_training_samples: number;
  detector_metrics: Record<string, number>;
  evaluation?: {
    type?: string;
    ground_truth?: boolean;
    note?: string;
  };
  sequence_model?: string;
  sequence_mode?: string;
  sequence_threshold?: number;
  sequence_feature_version?: string;
  sequence_method?: string;
  sequence_metrics?: Record<string, number>;
  sequence_evaluation?: {
    type?: string;
    ground_truth?: boolean;
    note?: string;
    public_validation?: Record<string, unknown>;
  };
  error?: string | null;
}

export interface AIAnomaly {
  source_ip: string;
  event_count: number;
  critical_events: number;
  failed_events: number;
  anomaly_score: number;
  reason: string;
}

export interface AIInsights {
  investigation_id: string;
  available: boolean;
  model: string;
  analyzed_events: number;
  suggested_categories: Array<{ category: string; count: number }>;
  anomalies: AIAnomaly[];
  summary: string;
}

export interface IntegrityChainResult {
  investigation_id: string;
  verified: boolean;
  record_count: number;
  head_hash: string;
  broken_at_sequence?: number | null;
  evidence_mismatches: string[];
}

export interface AuthUser {
  email: string;
  name: string;
  role: string;
}

export interface AuthStatus {
  enabled: boolean;
  authenticated: boolean;
  user: AuthUser | null;
  session_expires_at?: string | null;
  message?: string;
}

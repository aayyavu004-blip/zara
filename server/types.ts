export type ReviewStatus = 'Needs Review' | 'Confirmed' | 'Dismissed' | 'False Positive';
export type SeverityLevel = 'High' | 'Medium' | 'Low';

export interface CaseRecord {
  case_id: string;
  title: string;
  examiner: string;
  created_at: string;
  status: string;
  notes: string;
}

export interface EvidenceRecord {
  evidence_id: string;
  case_id: string;
  name: string;
  type: string;
  size: number;
  source: string;
  sha256: string;
  post_scan_sha256: string;
  readonly_path: string;
  working_path: string;
  imported_at: string;
  integrity_status: string;
}

export interface ArtifactRecord {
  artifact_id: string;
  evidence_id: string;
  case_id: string;
  type: string;
  value: string;
  raw_record: string;
  source_path: string;
  record_offset: string;
  event_time: string;
}

export interface ScoreFactor {
  factor: string;
  points: number;
  matched: boolean;
  reason: string;
}

export interface MlFeatures {
  hour_of_day: number;
  path_depth: number;
  source_event_count: number;
  is_external_ip: number;
  shannon_entropy: number;
}

export interface FindingRecord {
  finding_id: string;
  dedup_key: string;
  artifact_id: string;
  evidence_id: string;
  case_id: string;
  rule_id: string;
  rule_name: string;
  severity: SeverityLevel;
  score: number;
  score_breakdown: ScoreFactor[];
  explanation: string;
  ml_score: number;
  ml_is_anomaly: boolean;
  ml_features: MlFeatures;
  ml_disclaimer: string;
  review_status: ReviewStatus;
  examiner_notes: string;
  created_at: string;
  // Enriched joined fields for UI/API convenience
  artifact_type?: string;
  artifact_value?: string;
  raw_record?: string;
  source_path?: string;
  record_offset?: string;
  event_time?: string;
  evidence_name?: string;
}

export interface IocRecord {
  ioc_id: string;
  indicator_type: string;
  value: string;
  source: string;
  confidence: string;
  description: string;
}

export interface AuditEventRecord {
  event_id: string;
  case_id: string;
  user: string;
  action: string;
  timestamp: string;
  details: string;
}

export interface TestCheckResult {
  test_id: string;
  name: string;
  passed: boolean;
  expected: string;
  observed: string;
  duration_ms: number;
}

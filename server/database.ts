import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { v4Fallback } from './utils.ts';
import type {
  ArtifactRecord,
  AuditEventRecord,
  CaseRecord,
  EvidenceRecord,
  FindingRecord,
  IocRecord,
  MlFeatures,
  ReviewStatus,
  ScoreFactor,
  SeverityLevel,
} from './types.ts';

export const TOOL_NAME = 'Arun Cyber Triage';
export const TOOL_VERSION = 'Arun Cyber Triage v1.0';
export const RULE_VERSION = 'ACT-Rules-v1.0';
export const ML_ADVISORY_DISCLAIMER =
  'ADVISORY ML OUTPUT (Isolation Forest): Statistical outlier score based on event timing, path depth, and entropy. Not a verdict of maliciousness; requires human verification.';
export const HASH_AUTHENTICITY_DISCLAIMER =
  'A cryptographic SHA-256 hash proves byte-level identity at the time of measurement; it does not prove evidence authenticity or that a flagged artifact is malicious. All heuristic and AI/ML outputs are advisory.';

export class TriageDatabase {
  private db: DatabaseSync;

  constructor(dbPath: string, demoIocsPath: string) {
    const dir = path.dirname(dbPath);
    if (dir && dir !== '.') {
      fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.initSchema();
    this.seedIocs(demoIocsPath);
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS cases (
        case_id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        examiner TEXT NOT NULL,
        created_at TEXT NOT NULL,
        status TEXT NOT NULL,
        notes TEXT NOT NULL DEFAULT ''
      );

      CREATE TABLE IF NOT EXISTS evidence (
        evidence_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        size INTEGER NOT NULL,
        source TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        post_scan_sha256 TEXT NOT NULL DEFAULT '',
        readonly_path TEXT NOT NULL,
        working_path TEXT NOT NULL DEFAULT '',
        imported_at TEXT NOT NULL,
        integrity_status TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS artifacts (
        artifact_id TEXT PRIMARY KEY,
        evidence_id TEXT NOT NULL,
        case_id TEXT NOT NULL,
        type TEXT NOT NULL,
        value TEXT NOT NULL,
        raw_record TEXT NOT NULL,
        source_path TEXT NOT NULL,
        record_offset TEXT NOT NULL,
        event_time TEXT NOT NULL,
        FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE,
        FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS findings (
        finding_id TEXT PRIMARY KEY,
        dedup_key TEXT UNIQUE NOT NULL,
        artifact_id TEXT NOT NULL,
        evidence_id TEXT NOT NULL,
        case_id TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        rule_name TEXT NOT NULL,
        severity TEXT NOT NULL,
        score INTEGER NOT NULL,
        score_breakdown TEXT NOT NULL,
        explanation TEXT NOT NULL,
        ml_score REAL NOT NULL,
        ml_is_anomaly INTEGER NOT NULL,
        ml_features TEXT NOT NULL,
        review_status TEXT NOT NULL,
        examiner_notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        FOREIGN KEY (artifact_id) REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
        FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE,
        FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS iocs (
        ioc_id TEXT PRIMARY KEY,
        indicator_type TEXT NOT NULL,
        value TEXT NOT NULL,
        source TEXT NOT NULL,
        confidence TEXT NOT NULL,
        description TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        event_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        user TEXT NOT NULL,
        action TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        details TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
      CREATE INDEX IF NOT EXISTS idx_artifacts_case ON artifacts(case_id);
      CREATE INDEX IF NOT EXISTS idx_artifacts_evidence ON artifacts(evidence_id);
      CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id);
      CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_events(case_id);
    `);
  }

  private seedIocs(demoIocsPath: string): void {
    if (!fs.existsSync(demoIocsPath)) return;
    const raw = fs.readFileSync(demoIocsPath, 'utf8');
    const list = JSON.parse(raw) as IocRecord[];
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO iocs (ioc_id, indicator_type, value, source, confidence, description)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const item of list) {
      stmt.run(
        item.ioc_id,
        item.indicator_type,
        item.value,
        item.source,
        item.confidence,
        item.description
      );
    }
  }

  public close(): void {
    this.db.close();
  }

  public listIocs(): IocRecord[] {
    return this.db.prepare('SELECT * FROM iocs ORDER BY ioc_id ASC').all() as unknown as IocRecord[];
  }

  public createCase(input: {
    case_id?: string;
    title: string;
    examiner?: string;
    status?: string;
    notes?: string;
  }): CaseRecord {
    const case_id = input.case_id || `ACT-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${v4Fallback().slice(0, 6).toUpperCase()}`;
    const created_at = new Date().toISOString();
    const examiner = (input.examiner || 'Team Arun').trim() || 'Team Arun';
    const status = (input.status || 'Open').trim() || 'Open';
    const notes = (input.notes || '').trim();

    this.db
      .prepare(
        `INSERT INTO cases (case_id, title, examiner, created_at, status, notes)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(case_id, input.title.trim(), examiner, created_at, status, notes);

    this.logAudit(case_id, examiner, 'CASE_CREATED', `Created investigation case "${input.title.trim()}"`);
    return this.getCase(case_id)!;
  }

  public listCases(): CaseRecord[] {
    return this.db.prepare('SELECT * FROM cases ORDER BY created_at DESC').all() as unknown as CaseRecord[];
  }

  public getCase(caseId: string): CaseRecord | null {
    const row = this.db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId);
    return (row as unknown as CaseRecord) ?? null;
  }

  public insertEvidence(record: EvidenceRecord): EvidenceRecord {
    this.db
      .prepare(
        `INSERT INTO evidence (
          evidence_id, case_id, name, type, size, source, sha256,
          post_scan_sha256, readonly_path, working_path, imported_at, integrity_status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        record.evidence_id,
        record.case_id,
        record.name,
        record.type,
        record.size,
        record.source,
        record.sha256,
        record.post_scan_sha256,
        record.readonly_path,
        record.working_path,
        record.imported_at,
        record.integrity_status
      );
    return record;
  }

  public updateEvidenceIntegrity(
    evidenceId: string,
    postScanSha256: string,
    integrityStatus: string
  ): void {
    this.db
      .prepare(
        `UPDATE evidence SET post_scan_sha256 = ?, integrity_status = ? WHERE evidence_id = ?`
      )
      .run(postScanSha256, integrityStatus, evidenceId);
  }

  public listEvidence(caseId: string): EvidenceRecord[] {
    return this.db
      .prepare('SELECT * FROM evidence WHERE case_id = ? ORDER BY imported_at DESC')
      .all(caseId) as unknown as EvidenceRecord[];
  }

  public getEvidence(evidenceId: string): EvidenceRecord | null {
    const row = this.db.prepare('SELECT * FROM evidence WHERE evidence_id = ?').get(evidenceId);
    return (row as unknown as EvidenceRecord) ?? null;
  }

  public replaceArtifactsForEvidence(evidenceId: string, artifacts: ArtifactRecord[]): void {
    // Only insert new artifacts if not already present by (evidence_id, record_offset, type, value)
    // to preserve existing finding foreign keys during repeatable runs.
    const existing = this.db
      .prepare('SELECT artifact_id, type, value, record_offset FROM artifacts WHERE evidence_id = ?')
      .all(evidenceId) as Array<{
      artifact_id: string;
      type: string;
      value: string;
      record_offset: string;
    }>;

    const existingMap = new Map<string, string>();
    for (const row of existing) {
      existingMap.set(`${row.type}::${row.record_offset}::${row.value}`, row.artifact_id);
    }

    const insertStmt = this.db.prepare(`
      INSERT INTO artifacts (artifact_id, evidence_id, case_id, type, value, raw_record, source_path, record_offset, event_time)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    for (const art of artifacts) {
      const key = `${art.type}::${art.record_offset}::${art.value}`;
      const existingId = existingMap.get(key);
      if (existingId) {
        art.artifact_id = existingId;
      } else {
        insertStmt.run(
          art.artifact_id,
          art.evidence_id,
          art.case_id,
          art.type,
          art.value,
          art.raw_record,
          art.source_path,
          art.record_offset,
          art.event_time
        );
        existingMap.set(key, art.artifact_id);
      }
    }
  }

  public listArtifacts(caseId: string): ArtifactRecord[] {
    return this.db
      .prepare('SELECT * FROM artifacts WHERE case_id = ? ORDER BY event_time ASC, rowid ASC')
      .all(caseId) as unknown as ArtifactRecord[];
  }

  public upsertFinding(finding: FindingRecord): { inserted: boolean } {
    const existing = this.db
      .prepare('SELECT finding_id, review_status, examiner_notes FROM findings WHERE dedup_key = ?')
      .get(finding.dedup_key) as
      | { finding_id: string; review_status: ReviewStatus; examiner_notes: string }
      | undefined;

    if (existing) {
      // Preserve human review state & notes on repeatable re-analysis, while refreshing ML/score metadata
      this.db
        .prepare(
          `UPDATE findings
           SET score = ?, severity = ?, score_breakdown = ?, explanation = ?,
               ml_score = ?, ml_is_anomaly = ?, ml_features = ?
           WHERE dedup_key = ?`
        )
        .run(
          finding.score,
          finding.severity,
          JSON.stringify(finding.score_breakdown),
          finding.explanation,
          finding.ml_score,
          finding.ml_is_anomaly ? 1 : 0,
          JSON.stringify(finding.ml_features),
          finding.dedup_key
        );
      return { inserted: false };
    }

    this.db
      .prepare(
        `INSERT INTO findings (
          finding_id, dedup_key, artifact_id, evidence_id, case_id, rule_id, rule_name,
          severity, score, score_breakdown, explanation, ml_score, ml_is_anomaly, ml_features,
          review_status, examiner_notes, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        finding.finding_id,
        finding.dedup_key,
        finding.artifact_id,
        finding.evidence_id,
        finding.case_id,
        finding.rule_id,
        finding.rule_name,
        finding.severity,
        finding.score,
        JSON.stringify(finding.score_breakdown),
        finding.explanation,
        finding.ml_score,
        finding.ml_is_anomaly ? 1 : 0,
        JSON.stringify(finding.ml_features),
        finding.review_status,
        finding.examiner_notes,
        finding.created_at
      );

    return { inserted: true };
  }

  public listFindings(
    caseId: string,
    filters?: {
      severity?: string;
      artifact_type?: string;
      review_status?: string;
      search?: string;
    }
  ): FindingRecord[] {
    const clauses: string[] = ['f.case_id = ?'];
    const params: Array<string | number> = [caseId];

    if (filters?.severity && filters.severity !== 'All') {
      clauses.push('f.severity = ?');
      params.push(filters.severity);
    }
    if (filters?.artifact_type && filters.artifact_type !== 'All') {
      clauses.push('a.type = ?');
      params.push(filters.artifact_type);
    }
    if (filters?.review_status && filters.review_status !== 'All') {
      clauses.push('f.review_status = ?');
      params.push(filters.review_status);
    }
    if (filters?.search && filters.search.trim()) {
      const q = `%${filters.search.trim().toLowerCase()}%`;
      clauses.push(
        '(LOWER(a.value) LIKE ? OR LOWER(f.rule_name) LIKE ? OR LOWER(f.explanation) LIKE ? OR LOWER(a.source_path) LIKE ? OR LOWER(a.raw_record) LIKE ?)'
      );
      params.push(q, q, q, q, q);
    }

    const sql = `
      SELECT
        f.*,
        a.type AS artifact_type,
        a.value AS artifact_value,
        a.raw_record AS raw_record,
        a.source_path AS source_path,
        a.record_offset AS record_offset,
        a.event_time AS event_time,
        e.name AS evidence_name
      FROM findings f
      JOIN artifacts a ON f.artifact_id = a.artifact_id
      JOIN evidence e ON f.evidence_id = e.evidence_id
      WHERE ${clauses.join(' AND ')}
      ORDER BY f.score DESC, f.ml_score DESC, a.event_time ASC
    `;

    const rows = this.db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      finding_id: String(r.finding_id),
      dedup_key: String(r.dedup_key),
      artifact_id: String(r.artifact_id),
      evidence_id: String(r.evidence_id),
      case_id: String(r.case_id),
      rule_id: String(r.rule_id),
      rule_name: String(r.rule_name),
      severity: String(r.severity) as SeverityLevel,
      score: Number(r.score),
      score_breakdown: JSON.parse(String(r.score_breakdown)) as ScoreFactor[],
      explanation: String(r.explanation),
      ml_score: Number(r.ml_score),
      ml_is_anomaly: Boolean(r.ml_is_anomaly),
      ml_features: JSON.parse(String(r.ml_features)) as MlFeatures,
      ml_disclaimer: ML_ADVISORY_DISCLAIMER,
      review_status: String(r.review_status) as ReviewStatus,
      examiner_notes: String(r.examiner_notes ?? ''),
      created_at: String(r.created_at),
      artifact_type: String(r.artifact_type),
      artifact_value: String(r.artifact_value),
      raw_record: String(r.raw_record),
      source_path: String(r.source_path),
      record_offset: String(r.record_offset),
      event_time: String(r.event_time),
      evidence_name: String(r.evidence_name),
    }));
  }

  public getFinding(findingId: string): FindingRecord | null {
    const sql = `
      SELECT
        f.*,
        a.type AS artifact_type,
        a.value AS artifact_value,
        a.raw_record AS raw_record,
        a.source_path AS source_path,
        a.record_offset AS record_offset,
        a.event_time AS event_time,
        e.name AS evidence_name
      FROM findings f
      JOIN artifacts a ON f.artifact_id = a.artifact_id
      JOIN evidence e ON f.evidence_id = e.evidence_id
      WHERE f.finding_id = ?
    `;
    const r = this.db.prepare(sql).get(findingId) as Record<string, unknown> | undefined;
    if (!r) return null;
    return {
      finding_id: String(r.finding_id),
      dedup_key: String(r.dedup_key),
      artifact_id: String(r.artifact_id),
      evidence_id: String(r.evidence_id),
      case_id: String(r.case_id),
      rule_id: String(r.rule_id),
      rule_name: String(r.rule_name),
      severity: String(r.severity) as SeverityLevel,
      score: Number(r.score),
      score_breakdown: JSON.parse(String(r.score_breakdown)) as ScoreFactor[],
      explanation: String(r.explanation),
      ml_score: Number(r.ml_score),
      ml_is_anomaly: Boolean(r.ml_is_anomaly),
      ml_features: JSON.parse(String(r.ml_features)) as MlFeatures,
      ml_disclaimer: ML_ADVISORY_DISCLAIMER,
      review_status: String(r.review_status) as ReviewStatus,
      examiner_notes: String(r.examiner_notes ?? ''),
      created_at: String(r.created_at),
      artifact_type: String(r.artifact_type),
      artifact_value: String(r.artifact_value),
      raw_record: String(r.raw_record),
      source_path: String(r.source_path),
      record_offset: String(r.record_offset),
      event_time: String(r.event_time),
      evidence_name: String(r.evidence_name),
    };
  }

  public updateFindingReview(
    findingId: string,
    reviewStatus: ReviewStatus,
    examinerNotes: string,
    examiner = 'Team Arun'
  ): FindingRecord | null {
    const existing = this.getFinding(findingId);
    if (!existing) return null;

    this.db
      .prepare('UPDATE findings SET review_status = ?, examiner_notes = ? WHERE finding_id = ?')
      .run(reviewStatus, examinerNotes, findingId);

    this.logAudit(
      existing.case_id,
      examiner,
      'FINDING_REVIEWED',
      `Updated finding ${findingId} (${existing.rule_name}) to "${reviewStatus}"${examinerNotes ? ` with note: "${examinerNotes.slice(0, 120)}"` : ''}`
    );

    return this.getFinding(findingId);
  }

  public logAudit(caseId: string, user: string, action: string, details: string): AuditEventRecord {
    const event: AuditEventRecord = {
      event_id: `AUD-${v4Fallback().slice(0, 12).toUpperCase()}`,
      case_id: caseId,
      user: user || 'Team Arun',
      action,
      timestamp: new Date().toISOString(),
      details,
    };
    this.db
      .prepare(
        `INSERT INTO audit_events (event_id, case_id, user, action, timestamp, details)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(event.event_id, event.case_id, event.user, event.action, event.timestamp, event.details);
    return event;
  }

  public listAudit(caseId: string): AuditEventRecord[] {
    return this.db
      .prepare('SELECT * FROM audit_events WHERE case_id = ? ORDER BY timestamp DESC, rowid DESC')
      .all(caseId) as unknown as AuditEventRecord[];
  }
}

import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import multer from 'multer';
import {
  HASH_AUTHENTICITY_DISCLAIMER,
  ML_ADVISORY_DISCLAIMER,
  RULE_VERSION,
  TOOL_VERSION,
  TriageDatabase,
} from './database.ts';
import { ensureDemoDataset } from './demoData.ts';
import {
  MAX_FILE_SIZE_BYTES,
  ValidationError,
  preserveEvidenceFiles,
  validateEvidenceInput,
  verifyReadOnlyEvidenceIntegrity,
} from './ingestion.ts';
import { parseEvidenceWorkingCopy } from './parsers.ts';
import {
  REPORT_ANALYSIS_SCOPE,
  REPORT_LIMITATIONS,
  generateCsvReport,
  generateJsonReport,
  generatePdfReport,
} from './reports.ts';
import { evaluateCaseArtifacts } from './scoring.ts';
import { runAcceptanceMatrix } from './testsMatrix.ts';
import { v4Fallback } from './utils.ts';
import type { ReviewStatus } from './types.ts';

export interface TriageServerOptions {
  dbPath: string;
  vaultDir: string;
  demoDir: string;
  demoIocsPath: string;
  seedInitialCase?: boolean;
}

export function createTriageApiApp(options: TriageServerOptions): {
  app: express.Express;
  db: TriageDatabase;
} {
  const db = new TriageDatabase(options.dbPath, options.demoIocsPath);
  const demoCatalog = ensureDemoDataset(options.demoDir);

  if (options.seedInitialCase && db.listCases().length === 0) {
    const seededCase = db.createCase({
      case_id: 'ACT-DEMO-001',
      title: 'Workstation WS-04 — Suspected Credential Brute-Force & Persistence',
      examiner: 'Team Arun',
      status: 'In Triage',
      notes:
        'Synthetic hackathon demonstration dataset (IT HAPPENS @ RAALE #16). All IOCs and artifacts are synthetic.',
    });

    const coreFiles = [
      { file: 'auth_system.log', source: 'WS-04 /var/log/auth.log (Synthetic Demo)' },
      { file: 'windows_persistence.reg', source: 'WS-04 HKCU Registry Export (Synthetic Demo)' },
      { file: 'network_connections.csv', source: 'Perimeter Firewall NetFlow Export (Synthetic Demo)' },
      { file: 'disk_sample.raw', source: 'WS-04 Sector Sample Raw Image (Synthetic Demo)' },
    ];

    for (const item of coreFiles) {
      const fullPath = path.join(options.demoDir, item.file);
      if (fs.existsSync(fullPath)) {
        const buf = fs.readFileSync(fullPath);
        const { safeName, evidenceType } = validateEvidenceInput(item.file, buf);
        const preserved = preserveEvidenceFiles(seededCase.case_id, safeName, buf, options.vaultDir);
        const ev = db.insertEvidence({
          evidence_id: `EVD-${v4Fallback().slice(0, 10).toUpperCase()}`,
          case_id: seededCase.case_id,
          name: safeName,
          type: evidenceType,
          size: buf.length,
          source: item.source,
          sha256: preserved.sha256,
          post_scan_sha256: preserved.sha256,
          readonly_path: preserved.readonlyPath,
          working_path: preserved.workingPath,
          imported_at: new Date().toISOString(),
          integrity_status: 'Verified (Read-Only)',
        });
        db.logAudit(
          seededCase.case_id,
          'Team Arun',
          'EVIDENCE_IMPORTED',
          `Imported "${ev.name}" (${ev.size} bytes, SHA-256: ${ev.sha256}) from ${ev.source}`
        );
      }
    }

    // Run initial triage analysis on seeded case
    runAnalysisForCase(db, seededCase.case_id, 'Team Arun');
  }

  const app = express();
  app.use(express.json({ limit: '5mb' }));

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: MAX_FILE_SIZE_BYTES + 1024 * 1024 },
  });

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, tool: TOOL_VERSION, rules: RULE_VERSION });
  });

  app.get('/api/iocs', (_req, res) => {
    res.json(db.listIocs());
  });

  app.get('/api/demo-files', (_req, res) => {
    res.json(demoCatalog);
  });

  app.get('/api/demo-files/:filename', (req, res) => {
    const safe = path.basename(req.params.filename);
    const filePath = path.join(options.demoDir, safe);
    if (!fs.existsSync(filePath)) {
      res.status(404).json({ detail: `Demo file "${safe}" not found.` });
      return;
    }
    res.download(filePath, safe);
  });

  app.get('/api/cases', (_req, res) => {
    res.json(db.listCases());
  });

  app.post('/api/cases', (req, res) => {
    const title = String(req.body?.title ?? '').trim();
    if (!title) {
      res.status(400).json({ detail: 'Case title is required.' });
      return;
    }
    const created = db.createCase({
      title,
      examiner: String(req.body?.examiner ?? 'Team Arun'),
      status: String(req.body?.status ?? 'Open'),
      notes: String(req.body?.notes ?? ''),
    });
    res.status(201).json(created);
  });

  app.get('/api/cases/:caseId/dashboard', (req, res) => {
    const c = db.getCase(req.params.caseId);
    if (!c) {
      res.status(404).json({ detail: 'Case not found.' });
      return;
    }
    const evidence = db.listEvidence(c.case_id);
    const artifacts = db.listArtifacts(c.case_id);
    const findings = db.listFindings(c.case_id);
    const audit = db.listAudit(c.case_id);

    const severityCounts = {
      High: findings.filter((f) => f.severity === 'High').length,
      Medium: findings.filter((f) => f.severity === 'Medium').length,
      Low: findings.filter((f) => f.severity === 'Low').length,
    };

    const categoryMap = new Map<string, number>();
    for (const a of artifacts) {
      categoryMap.set(a.type, (categoryMap.get(a.type) ?? 0) + 1);
    }
    const categoryCounts = Array.from(categoryMap.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count);

    const allVerified =
      evidence.length > 0 && evidence.every((e) => e.integrity_status === 'Verified (Read-Only)');
    const hasMismatch = evidence.some((e) => e.integrity_status === 'INTEGRITY MISMATCH');

    res.json({
      case: c,
      tool_version: TOOL_VERSION,
      rule_version: RULE_VERSION,
      stats: {
        evidence_count: evidence.length,
        artifact_count: artifacts.length,
        finding_count: findings.length,
        severity_counts: severityCounts,
        ml_anomaly_count: findings.filter((f) => f.ml_is_anomaly).length,
        integrity_summary:
          evidence.length === 0
            ? 'No Evidence'
            : hasMismatch
              ? 'INTEGRITY MISMATCH'
              : allVerified
                ? 'Verified (Read-Only)'
                : 'Pending Verification',
      },
      category_counts: categoryCounts,
      recent_audit: audit.slice(0, 8),
    });
  });

  app.get('/api/cases/:caseId/evidence', (req, res) => {
    const c = db.getCase(req.params.caseId);
    if (!c) {
      res.status(404).json({ detail: 'Case not found.' });
      return;
    }
    res.json(db.listEvidence(c.case_id));
  });

  app.post('/api/cases/:caseId/evidence', (req, res) => {
    upload.single('file')(req, res, (uploadErr: unknown) => {
      if (uploadErr) {
        const msg = uploadErr instanceof Error ? uploadErr.message : 'Upload failed';
        res.status(400).json({ detail: msg });
        return;
      }
      const c = db.getCase(req.params.caseId);
      if (!c) {
        res.status(404).json({ detail: 'Case not found.' });
        return;
      }
      if (!req.file) {
        res.status(400).json({ detail: 'No evidence file attached in multipart field "file".' });
        return;
      }

      try {
        const { safeName, evidenceType } = validateEvidenceInput(
          req.file.originalname,
          req.file.buffer
        );
        const sourceDesc = String(req.body?.source ?? '').trim() || 'Authorized Examiner Upload';
        const examiner = String(req.body?.examiner ?? c.examiner).trim() || c.examiner;

        const preserved = preserveEvidenceFiles(
          c.case_id,
          safeName,
          req.file.buffer,
          options.vaultDir
        );

        const ev = db.insertEvidence({
          evidence_id: `EVD-${v4Fallback().slice(0, 10).toUpperCase()}`,
          case_id: c.case_id,
          name: safeName,
          type: evidenceType,
          size: req.file.buffer.length,
          source: sourceDesc,
          sha256: preserved.sha256,
          post_scan_sha256: preserved.sha256,
          readonly_path: preserved.readonlyPath,
          working_path: preserved.workingPath,
          imported_at: new Date().toISOString(),
          integrity_status: 'Verified (Read-Only)',
        });

        db.logAudit(
          c.case_id,
          examiner,
          'EVIDENCE_IMPORTED',
          `Imported "${ev.name}" (${ev.size} bytes, SHA-256: ${ev.sha256}) from "${ev.source}"`
        );
        db.logAudit(
          c.case_id,
          examiner,
          'HASH_VERIFIED',
          `Read-only vault file locked (chmod 444) and SHA-256 verified for "${ev.name}"`
        );

        res.status(201).json(ev);
      } catch (err) {
        if (err instanceof ValidationError) {
          res.status(err.statusCode).json({ detail: err.message });
          return;
        }
        const msg = err instanceof Error ? err.message : 'Unexpected validation error';
        res.status(400).json({ detail: msg });
      }
    });
  });

  app.post('/api/cases/:caseId/import-demo', (req, res) => {
    const c = db.getCase(req.params.caseId);
    if (!c) {
      res.status(404).json({ detail: 'Case not found.' });
      return;
    }
    const requestedFile = String(req.body?.filename ?? '').trim();
    const targets = requestedFile
      ? [requestedFile]
      : ['auth_system.log', 'windows_persistence.reg', 'network_connections.csv', 'disk_sample.raw'];

    const imported = [];
    for (const filename of targets) {
      const safeReq = path.basename(filename);
      const fullPath = path.join(options.demoDir, safeReq);
      if (!fs.existsSync(fullPath)) {
        res.status(404).json({ detail: `Demo dataset file "${safeReq}" not found.` });
        return;
      }
      const buf = fs.readFileSync(fullPath);
      try {
        const { safeName, evidenceType } = validateEvidenceInput(safeReq, buf);
        const preserved = preserveEvidenceFiles(c.case_id, safeName, buf, options.vaultDir);
        const ev = db.insertEvidence({
          evidence_id: `EVD-${v4Fallback().slice(0, 10).toUpperCase()}`,
          case_id: c.case_id,
          name: safeName,
          type: evidenceType,
          size: buf.length,
          source: `Demo Dataset (${safeName})`,
          sha256: preserved.sha256,
          post_scan_sha256: preserved.sha256,
          readonly_path: preserved.readonlyPath,
          working_path: preserved.workingPath,
          imported_at: new Date().toISOString(),
          integrity_status: 'Verified (Read-Only)',
        });
        db.logAudit(
          c.case_id,
          c.examiner,
          'EVIDENCE_IMPORTED',
          `Imported demo sample "${ev.name}" (SHA-256: ${ev.sha256})`
        );
        imported.push(ev);
      } catch (err) {
        if (err instanceof ValidationError) {
          res.status(err.statusCode).json({ detail: err.message });
          return;
        }
        throw err;
      }
    }

    res.status(201).json({ imported });
  });

  app.post('/api/cases/:caseId/analyze', (req, res) => {
    const c = db.getCase(req.params.caseId);
    if (!c) {
      res.status(404).json({ detail: 'Case not found.' });
      return;
    }
    const examiner = String(req.body?.examiner ?? c.examiner).trim() || c.examiner;
    const result = runAnalysisForCase(db, c.case_id, examiner);
    res.json(result);
  });

  app.get('/api/cases/:caseId/findings', (req, res) => {
    const c = db.getCase(req.params.caseId);
    if (!c) {
      res.status(404).json({ detail: 'Case not found.' });
      return;
    }
    const findings = db.listFindings(c.case_id, {
      severity: String(req.query.severity ?? 'All'),
      artifact_type: String(req.query.artifact_type ?? 'All'),
      review_status: String(req.query.review_status ?? 'All'),
      search: String(req.query.search ?? ''),
    });
    res.json(findings);
  });

  app.patch('/api/findings/:findingId', (req, res) => {
    const allowedStatuses = new Set(['Needs Review', 'Confirmed', 'Dismissed', 'False Positive']);
    const reviewStatus = String(req.body?.review_status ?? '') as ReviewStatus;
    if (!allowedStatuses.has(reviewStatus)) {
      res.status(400).json({
        detail: `Invalid review_status. Expected one of: ${Array.from(allowedStatuses).join(', ')}`,
      });
      return;
    }
    const notes = String(req.body?.examiner_notes ?? '');
    const examiner = String(req.body?.examiner ?? 'Team Arun');
    const updated = db.updateFindingReview(req.params.findingId, reviewStatus, notes, examiner);
    if (!updated) {
      res.status(404).json({ detail: 'Finding not found.' });
      return;
    }
    res.json(updated);
  });

  app.get('/api/cases/:caseId/timeline', (req, res) => {
    const c = db.getCase(req.params.caseId);
    if (!c) {
      res.status(404).json({ detail: 'Case not found.' });
      return;
    }
    const sourceFilter = String(req.query.source ?? 'All');
    const severityFilter = String(req.query.severity ?? 'All');
    const searchFilter = String(req.query.search ?? '').trim().toLowerCase();

    const artifacts = db.listArtifacts(c.case_id);
    const findings = db.listFindings(c.case_id);
    const findingByArtifact = new Map<string, (typeof findings)[number]>();
    for (const f of findings) {
      const existing = findingByArtifact.get(f.artifact_id);
      if (!existing || f.score > existing.score) {
        findingByArtifact.set(f.artifact_id, f);
      }
    }

    const events = artifacts
      .map((a) => {
        const linked = findingByArtifact.get(a.artifact_id);
        return {
          artifact_id: a.artifact_id,
          evidence_id: a.evidence_id,
          event_time: a.event_time,
          source_path: a.source_path,
          record_offset: a.record_offset,
          type: a.type,
          value: a.value,
          raw_record: a.raw_record,
          finding_id: linked?.finding_id ?? null,
          severity: linked?.severity ?? 'Info',
          score: linked?.score ?? 0,
          rule_name: linked?.rule_name ?? null,
          ml_score: linked?.ml_score ?? null,
        };
      })
      .filter((ev) => {
        if (sourceFilter !== 'All' && ev.source_path !== sourceFilter) return false;
        if (severityFilter !== 'All' && ev.severity !== severityFilter) return false;
        if (searchFilter) {
          const hay = `${ev.value} ${ev.raw_record} ${ev.source_path} ${ev.type}`.toLowerCase();
          if (!hay.includes(searchFilter)) return false;
        }
        return true;
      })
      .sort((a, b) => {
        // Put known ISO timestamps chronologically first, UNKNOWN_TZ last
        if (a.event_time === 'UNKNOWN_TZ' && b.event_time !== 'UNKNOWN_TZ') return 1;
        if (a.event_time !== 'UNKNOWN_TZ' && b.event_time === 'UNKNOWN_TZ') return -1;
        return a.event_time.localeCompare(b.event_time);
      });

    res.json({
      events,
      sources: Array.from(new Set(artifacts.map((a) => a.source_path))),
    });
  });

  app.get('/api/cases/:caseId/audit', (req, res) => {
    const c = db.getCase(req.params.caseId);
    if (!c) {
      res.status(404).json({ detail: 'Case not found.' });
      return;
    }
    res.json(db.listAudit(c.case_id));
  });

  app.get('/api/cases/:caseId/report-meta', (req, res) => {
    const c = db.getCase(req.params.caseId);
    if (!c) {
      res.status(404).json({ detail: 'Case not found.' });
      return;
    }
    res.json({
      tool_version: TOOL_VERSION,
      rule_version: RULE_VERSION,
      disclaimer: HASH_AUTHENTICITY_DISCLAIMER,
      ml_disclaimer: ML_ADVISORY_DISCLAIMER,
      analysis_scope: REPORT_ANALYSIS_SCOPE,
      limitations: REPORT_LIMITATIONS,
    });
  });

  app.get('/api/cases/:caseId/export/:fmt', async (req, res) => {
    const c = db.getCase(req.params.caseId);
    if (!c) {
      res.status(404).json({ detail: 'Case not found.' });
      return;
    }
    const fmt = req.params.fmt.toLowerCase();
    const evidence = db.listEvidence(c.case_id);
    const artifacts = db.listArtifacts(c.case_id);
    const findings = db.listFindings(c.case_id);
    const audit = db.listAudit(c.case_id);

    if (fmt === 'json') {
      const jsonStr = generateJsonReport(c, evidence, artifacts, findings, audit);
      db.logAudit(c.case_id, c.examiner, 'REPORT_EXPORTED', `Exported JSON report (${findings.length} findings)`);
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${c.case_id}_report.json"`);
      res.send(jsonStr);
      return;
    }

    if (fmt === 'csv') {
      const csvStr = generateCsvReport(c, evidence, findings);
      db.logAudit(c.case_id, c.examiner, 'REPORT_EXPORTED', `Exported CSV report (${findings.length} findings)`);
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${c.case_id}_findings.csv"`);
      res.send(csvStr);
      return;
    }

    if (fmt === 'pdf') {
      const pdfBuf = await generatePdfReport(c, evidence, artifacts, findings, audit);
      db.logAudit(c.case_id, c.examiner, 'REPORT_EXPORTED', `Exported PDF investigation report (${pdfBuf.length} bytes)`);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${c.case_id}_investigation_report.pdf"`);
      res.send(pdfBuf);
      return;
    }

    res.status(400).json({ detail: `Unsupported export format "${fmt}". Allowed: pdf, json, csv.` });
  });

  app.post('/api/tests/run', async (_req, res) => {
    try {
      const results = await runAcceptanceMatrix();
      res.json({
        total: results.length,
        passed: results.filter((r) => r.passed).length,
        results,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Test runner failed';
      res.status(500).json({ detail: msg });
    }
  });

  return { app, db };
}

export function runAnalysisForCase(db: TriageDatabase, caseId: string, examiner: string) {
  const evidenceList = db.listEvidence(caseId);
  db.logAudit(
    caseId,
    examiner,
    'ANALYSIS_STARTED',
    `Started triage analysis (${RULE_VERSION}) across ${evidenceList.length} evidence files`
  );

  // 1. Parse every evidence working copy (never modifying readonly files)
  for (const ev of evidenceList) {
    const parsed = parseEvidenceWorkingCopy(ev);
    db.replaceArtifactsForEvidence(ev.evidence_id, parsed);
  }

  // 2. Evaluate all case artifacts with deterministic rules, corroboration, and Isolation Forest ML
  const allArtifacts = db.listArtifacts(caseId);
  const iocs = db.listIocs();
  const evaluated = evaluateCaseArtifacts(caseId, allArtifacts, iocs);

  let newFindingsCount = 0;
  for (const finding of evaluated) {
    const { inserted } = db.upsertFinding(finding);
    if (inserted) newFindingsCount++;
  }

  // 3. Post-scan SHA-256 integrity re-verification on readonly vault files
  const integrityResults: Array<{ evidence_id: string; name: string; integrity_status: string }> = [];
  for (const ev of evidenceList) {
    const check = verifyReadOnlyEvidenceIntegrity(ev.readonly_path, ev.sha256);
    db.updateEvidenceIntegrity(ev.evidence_id, check.postScanSha256, check.integrityStatus);
    integrityResults.push({
      evidence_id: ev.evidence_id,
      name: ev.name,
      integrity_status: check.integrityStatus,
    });
    db.logAudit(
      caseId,
      examiner,
      'HASH_VERIFIED',
      `Post-analysis SHA-256 check for "${ev.name}": ${check.integrityStatus} (${check.postScanSha256})`
    );
  }

  const allFindings = db.listFindings(caseId);
  db.logAudit(
    caseId,
    examiner,
    'ANALYSIS_COMPLETED',
    `Completed triage analysis (${RULE_VERSION}): ${allArtifacts.length} artifacts, ${allFindings.length} total findings (${newFindingsCount} newly created)`
  );

  return {
    case_id: caseId,
    rule_version: RULE_VERSION,
    artifact_count: allArtifacts.length,
    finding_count: allFindings.length,
    new_findings: newFindingsCount,
    integrity_results: integrityResults,
  };
}

import PDFDocument from 'pdfkit';
import {
  HASH_AUTHENTICITY_DISCLAIMER,
  ML_ADVISORY_DISCLAIMER,
  RULE_VERSION,
  TOOL_NAME,
  TOOL_VERSION,
} from './database.ts';
import type {
  ArtifactRecord,
  AuditEventRecord,
  CaseRecord,
  EvidenceRecord,
  FindingRecord,
} from './types.ts';

export const REPORT_ANALYSIS_SCOPE =
  'Automated triage across supported formats: System/Auth Logs (.log, .txt), Network/Process Records (.csv, .json), Windows Registry Exports (.reg), and Raw Disk Image Headers/Strings (.raw, .img, .dd).';

export const REPORT_LIMITATIONS = [
  'Triage assistant only: does not issue autonomous forensic verdicts; every finding requires human investigator verification.',
  'Matches indicators only against the local configured IOC dataset (demo_iocs.json) without live external threat-intel queries.',
  'Raw disk images (.raw/.img/.dd) undergo non-destructive header/signature inspection and printable ASCII extraction without live filesystem mounting.',
  'Records lacking explicit timezone offsets are marked UNKNOWN_TZ rather than assuming UTC.',
  'Advisory Isolation Forest ML detects statistical outliers across numeric features and cannot independently prove malicious intent.',
];

export function generateJsonReport(
  caseData: CaseRecord,
  evidence: EvidenceRecord[],
  artifacts: ArtifactRecord[],
  findings: FindingRecord[],
  auditEvents: AuditEventRecord[]
): string {
  const generatedAt = new Date().toISOString();
  const severityCounts = {
    High: findings.filter((f) => f.severity === 'High').length,
    Medium: findings.filter((f) => f.severity === 'Medium').length,
    Low: findings.filter((f) => f.severity === 'Low').length,
  };

  const payload = {
    tool_name: TOOL_NAME,
    tool_version: TOOL_VERSION,
    rule_version: RULE_VERSION,
    generated_at_utc: generatedAt,
    forensic_disclaimer: HASH_AUTHENTICITY_DISCLAIMER,
    ml_disclaimer: ML_ADVISORY_DISCLAIMER,
    analysis_scope: REPORT_ANALYSIS_SCOPE,
    limitations: REPORT_LIMITATIONS,
    case: caseData,
    summary: {
      evidence_count: evidence.length,
      artifact_count: artifacts.length,
      finding_count: findings.length,
      severity_counts: severityCounts,
    },
    evidence_inventory: evidence.map((e) => ({
      evidence_id: e.evidence_id,
      name: e.name,
      type: e.type,
      size_bytes: e.size,
      source: e.source,
      sha256_at_import: e.sha256,
      post_scan_sha256: e.post_scan_sha256,
      integrity_status: e.integrity_status,
      imported_at: e.imported_at,
    })),
    findings: findings.map((f) => ({
      finding_id: f.finding_id,
      rule_id: f.rule_id,
      rule_name: f.rule_name,
      severity: f.severity,
      score: f.score,
      score_breakdown: f.score_breakdown,
      observed_fact: {
        artifact_type: f.artifact_type,
        indicator_value: f.artifact_value,
        raw_record: f.raw_record,
        source_file: f.source_path,
        record_offset: f.record_offset,
        event_time: f.event_time,
      },
      analyst_interpretation: {
        explanation: f.explanation,
        review_status: f.review_status,
        examiner_notes: f.examiner_notes,
      },
      advisory_ml: {
        ml_score: f.ml_score,
        ml_is_anomaly: f.ml_is_anomaly,
        ml_features: f.ml_features,
        disclaimer: ML_ADVISORY_DISCLAIMER,
      },
    })),
    timeline: artifacts
      .slice()
      .sort((a, b) => a.event_time.localeCompare(b.event_time))
      .slice(0, 200),
    audit_trail: auditEvents,
  };

  return JSON.stringify(payload, null, 2);
}

function csvEscape(val: unknown): string {
  const str = String(val ?? '').replace(/\r?\n/g, ' ');
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function generateCsvReport(
  caseData: CaseRecord,
  evidence: EvidenceRecord[],
  findings: FindingRecord[]
): string {
  const generatedAt = new Date().toISOString();
  const evidenceHashMap = new Map<string, string>();
  for (const e of evidence) {
    evidenceHashMap.set(e.evidence_id, e.sha256);
  }

  const headers = [
    'tool_version',
    'rule_version',
    'generated_at_utc',
    'case_id',
    'case_title',
    'finding_id',
    'severity',
    'score',
    'rule_id',
    'rule_name',
    'observed_artifact_type',
    'observed_indicator',
    'observed_raw_record',
    'source_file',
    'record_offset',
    'event_time',
    'evidence_sha256',
    'score_explanation',
    'score_breakdown',
    'advisory_ml_score',
    'advisory_ml_anomaly',
    'review_status',
    'examiner_notes',
    'scope_and_limitations',
  ];

  const rows: string[] = [headers.join(',')];

  if (findings.length === 0) {
    rows.push(
      [
        TOOL_VERSION,
        RULE_VERSION,
        generatedAt,
        caseData.case_id,
        caseData.title,
        'NONE',
        'Info',
        0,
        'N/A',
        'No suspicious findings flagged',
        'none',
        'N/A',
        'N/A',
        'N/A',
        'N/A',
        generatedAt,
        evidence[0]?.sha256 ?? 'N/A',
        'No deterministic or anomaly findings triggered.',
        'None',
        0,
        false,
        'Needs Review',
        '',
        `${REPORT_ANALYSIS_SCOPE} | ${HASH_AUTHENTICITY_DISCLAIMER}`,
      ]
        .map(csvEscape)
        .join(',')
    );
  } else {
    for (const f of findings) {
      const breakdownSummary = f.score_breakdown
        .filter((b) => b.matched)
        .map((b) => `${b.factor}:+${b.points}`)
        .join('; ');
      rows.push(
        [
          TOOL_VERSION,
          RULE_VERSION,
          generatedAt,
          caseData.case_id,
          caseData.title,
          f.finding_id,
          f.severity,
          f.score,
          f.rule_id,
          f.rule_name,
          f.artifact_type ?? '',
          f.artifact_value ?? '',
          f.raw_record ?? '',
          f.source_path ?? '',
          f.record_offset ?? '',
          f.event_time ?? '',
          evidenceHashMap.get(f.evidence_id) ?? '',
          f.explanation,
          breakdownSummary || 'ML Advisory Only',
          f.ml_score.toFixed(2),
          f.ml_is_anomaly,
          f.review_status,
          f.examiner_notes,
          `${REPORT_ANALYSIS_SCOPE} | ${HASH_AUTHENTICITY_DISCLAIMER}`,
        ]
          .map(csvEscape)
          .join(',')
      );
    }
  }

  return rows.join('\n');
}

export function generatePdfReport(
  caseData: CaseRecord,
  evidence: EvidenceRecord[],
  artifacts: ArtifactRecord[],
  findings: FindingRecord[],
  auditEvents: AuditEventRecord[]
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 42, size: 'A4', bufferPages: true });
    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const generatedAt = new Date().toISOString();
    const pageWidth = doc.page.width - 84;

    const sectionTitle = (title: string) => {
      if (doc.y > 700) doc.addPage();
      doc.moveDown(0.7);
      doc.font('Helvetica-Bold').fontSize(12).fillColor('#0F172A').text(title);
      doc
        .moveTo(42, doc.y + 2)
        .lineTo(42 + pageWidth, doc.y + 2)
        .strokeColor('#CBD5E1')
        .lineWidth(0.8)
        .stroke();
      doc.moveDown(0.5);
    };

    // 1. Header Banner
    doc.rect(42, 42, pageWidth, 64).fill('#0F172A');
    doc
      .font('Helvetica-Bold')
      .fontSize(16)
      .fillColor('#F8FAFC')
      .text('ARUN CYBER TRIAGE (ACT) — DFIR INVESTIGATION REPORT', 54, 54);
    doc
      .font('Helvetica')
      .fontSize(9)
      .fillColor('#94A3B8')
      .text(
        `Tool: ${TOOL_VERSION}  |  Rules: ${RULE_VERSION}  |  Generated (UTC): ${generatedAt}`,
        54,
        78
      );
    doc.y = 118;

    // 2. Case Summary
    sectionTitle('1. Case Overview & Metadata');
    doc.font('Helvetica').fontSize(9.5).fillColor('#1E293B');
    const metaPairs: Array<[string, string]> = [
      ['Case ID', caseData.case_id],
      ['Case Title', caseData.title],
      ['Examiner / Team', caseData.examiner],
      ['Case Status', caseData.status],
      ['Created At (UTC)', caseData.created_at],
      ['Examiner Notes', caseData.notes || 'None recorded'],
    ];
    for (const [k, v] of metaPairs) {
      doc.font('Helvetica-Bold').text(`${k}: `, { continued: true }).font('Helvetica').text(v);
    }

    // 3. Mandatory Forensic Disclaimer Box
    doc.moveDown(0.7);
    const boxY = doc.y;
    doc.rect(42, boxY, pageWidth, 56).fillAndStroke('#FEF3C7', '#D97706');
    doc
      .font('Helvetica-Bold')
      .fontSize(9)
      .fillColor('#92400E')
      .text('FORENSIC INTEGRITY & ADVISORY DISCLAIMER', 52, boxY + 8);
    doc
      .font('Helvetica')
      .fontSize(8.5)
      .fillColor('#78350F')
      .text(`${HASH_AUTHENTICITY_DISCLAIMER} ${ML_ADVISORY_DISCLAIMER}`, 52, boxY + 21, {
        width: pageWidth - 20,
      });
    doc.y = boxY + 64;

    // 4. Evidence Inventory & SHA-256 Verification
    sectionTitle(`2. Evidence Inventory & SHA-256 Integrity (${evidence.length} files)`);
    if (evidence.length === 0) {
      doc.font('Helvetica').fontSize(9).fillColor('#475569').text('No evidence files imported.');
    } else {
      for (const ev of evidence) {
        if (doc.y > 720) doc.addPage();
        doc
          .font('Helvetica-Bold')
          .fontSize(9.5)
          .fillColor('#0F172A')
          .text(`${ev.name} (${ev.type} · ${ev.size} bytes)`);
        doc
          .font('Helvetica')
          .fontSize(8.5)
          .fillColor('#334155')
          .text(`Source: ${ev.source}  |  Imported: ${ev.imported_at}  |  Status: ${ev.integrity_status}`)
          .text(`Import SHA-256:    ${ev.sha256}`)
          .text(`Post-Scan SHA-256: ${ev.post_scan_sha256 || ev.sha256}`);
        doc.moveDown(0.4);
      }
    }

    // 5. Severity & Category Summary
    const highCount = findings.filter((f) => f.severity === 'High').length;
    const medCount = findings.filter((f) => f.severity === 'Medium').length;
    const lowCount = findings.filter((f) => f.severity === 'Low').length;
    sectionTitle('3. Analysis Summary');
    doc
      .font('Helvetica')
      .fontSize(9.5)
      .fillColor('#1E293B')
      .text(
        `Total Extracted Artifacts: ${artifacts.length}  |  Total Findings: ${findings.length} (High: ${highCount}, Medium: ${medCount}, Low: ${lowCount})`
      );

    // 6. Prioritized Findings
    sectionTitle(`4. Prioritized Findings (${findings.length})`);
    if (findings.length === 0) {
      doc.font('Helvetica').fontSize(9).fillColor('#475569').text('No suspicious findings recorded.');
    } else {
      for (const f of findings.slice(0, 60)) {
        if (doc.y > 660) doc.addPage();
        const sevColor =
          f.severity === 'High' ? '#DC2626' : f.severity === 'Medium' ? '#D97706' : '#2563EB';
        doc
          .font('Helvetica-Bold')
          .fontSize(10)
          .fillColor(sevColor)
          .text(`[${f.severity.toUpperCase()} · ${f.score}/100] ${f.rule_name} (${f.finding_id})`);

        doc
          .font('Helvetica-Bold')
          .fontSize(8.5)
          .fillColor('#0F172A')
          .text('Observed Fact: ', { continued: true })
          .font('Helvetica')
          .text(
            `${f.artifact_type}: ${f.artifact_value} | Source: ${f.source_path} (${f.record_offset}) | Time: ${f.event_time}`
          );

        doc
          .font('Helvetica')
          .fontSize(8)
          .fillColor('#475569')
          .text(`Raw Record: ${(f.raw_record || '').slice(0, 220)}`);

        const matchedFactors = f.score_breakdown
          .filter((b) => b.matched)
          .map((b) => `${b.factor} (+${b.points})`)
          .join(', ');
        doc
          .font('Helvetica-Bold')
          .fontSize(8.5)
          .fillColor('#0F172A')
          .text('Rule / Score Breakdown: ', { continued: true })
          .font('Helvetica')
          .text(matchedFactors || 'None (Advisory ML only)');

        doc
          .font('Helvetica-Bold')
          .fontSize(8.5)
          .fillColor('#0F172A')
          .text('Advisory ML Score: ', { continued: true })
          .font('Helvetica')
          .text(
            `${f.ml_score.toFixed(2)} (${f.ml_is_anomaly ? 'Outlier Flagged' : 'Within Baseline'}) — Advisory only`
          );

        doc
          .font('Helvetica-Bold')
          .fontSize(8.5)
          .fillColor('#0F172A')
          .text('Examiner Review Status: ', { continued: true })
          .font('Helvetica')
          .text(`${f.review_status}${f.examiner_notes ? ` | Notes: ${f.examiner_notes}` : ''}`);

        doc.moveDown(0.5);
      }
    }

    // 7. Timeline Snapshot
    sectionTitle('5. Chronological Timeline Snapshot (Top 25 Events)');
    const sortedTimeline = artifacts
      .slice()
      .sort((a, b) => a.event_time.localeCompare(b.event_time))
      .slice(0, 25);
    for (const item of sortedTimeline) {
      if (doc.y > 730) doc.addPage();
      doc
        .font('Helvetica')
        .fontSize(8)
        .fillColor('#334155')
        .text(
          `${item.event_time} | ${item.source_path} (${item.record_offset}) | [${item.type}] ${item.value.slice(0, 90)}`
        );
    }

    // 8. Audit & Limitations
    sectionTitle('6. Scope, Limitations & Chain-of-Custody Snapshot');
    doc.font('Helvetica-Bold').fontSize(8.5).fillColor('#0F172A').text('Analysis Scope:');
    doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(REPORT_ANALYSIS_SCOPE);
    doc.moveDown(0.3);
    doc.font('Helvetica-Bold').fontSize(8.5).fillColor('#0F172A').text('Known Limitations:');
    for (const lim of REPORT_LIMITATIONS) {
      doc.font('Helvetica').fontSize(8.5).fillColor('#334155').text(`• ${lim}`);
    }
    doc.moveDown(0.4);
    doc
      .font('Helvetica-Bold')
      .fontSize(8.5)
      .fillColor('#0F172A')
      .text(`Recent Audit Trail Events (${auditEvents.length} total):`);
    for (const ev of auditEvents.slice(0, 12)) {
      if (doc.y > 740) doc.addPage();
      doc
        .font('Helvetica')
        .fontSize(8)
        .fillColor('#475569')
        .text(`${ev.timestamp} | ${ev.user} | ${ev.action} | ${ev.details.slice(0, 120)}`);
    }

    doc.end();
  });
}

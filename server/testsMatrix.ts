import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createTriageApiApp } from './appFactory.ts';
import { sha256Buffer } from './utils.ts';
import type { TestCheckResult } from './types.ts';

async function httpMultipartUpload(
  baseUrl: string,
  caseId: string,
  filename: string,
  content: Buffer,
  source = 'T1-T12 Automated Test'
): Promise<{ status: number; json: Record<string, unknown> }> {
  const form = new FormData();
  const blob = new Blob([new Uint8Array(content)], { type: 'application/octet-stream' });
  form.append('file', blob, filename);
  form.append('source', source);
  form.append('examiner', 'Automated Test Suite');

  const resp = await fetch(`${baseUrl}/api/cases/${caseId}/evidence`, {
    method: 'POST',
    body: form,
  });
  const json = (await resp.json()) as Record<string, unknown>;
  return { status: resp.status, json };
}

export async function runAcceptanceMatrix(): Promise<TestCheckResult[]> {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'act-test-'));
  const dbPath = path.join(tmpRoot, 'test_triage.db');
  const vaultDir = path.join(tmpRoot, 'vault');
  const demoDir = path.join(tmpRoot, 'demo_dataset');
  const demoIocsPath = path.resolve(process.cwd(), 'demo_iocs.json');

  const { app, db } = createTriageApiApp({
    dbPath,
    vaultDir,
    demoDir,
    demoIocsPath,
    seedInitialCase: false,
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  const baseUrl = `http://127.0.0.1:${port}`;

  const results: TestCheckResult[] = [];

  const runTest = async (
    test_id: string,
    name: string,
    expected: string,
    fn: () => Promise<string>
  ) => {
    const start = Date.now();
    try {
      const observed = await fn();
      results.push({
        test_id,
        name,
        passed: true,
        expected,
        observed,
        duration_ms: Date.now() - start,
      });
    } catch (err) {
      results.push({
        test_id,
        name,
        passed: false,
        expected,
        observed: err instanceof Error ? err.message : String(err),
        duration_ms: Date.now() - start,
      });
    }
  };

  try {
    // Create primary test case
    const caseResp = await fetch(`${baseUrl}/api/cases`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'T1-T12 Automated Verification Case', examiner: 'Team Arun' }),
    });
    const testCase = (await caseResp.json()) as { case_id: string };
    const caseId = testCase.case_id;

    const authLogBytes = fs.readFileSync(path.join(demoDir, 'auth_system.log'));
    const expectedAuthHash = sha256Buffer(authLogBytes);
    let uploadedReadOnlyPath = '';

    // T1 — Supported evidence
    await runTest(
      'T1',
      'Supported evidence import',
      'Metadata displayed and evidence linked to case',
      async () => {
        const up = await httpMultipartUpload(baseUrl, caseId, 'auth_system.log', authLogBytes);
        if (up.status !== 201) throw new Error(`Expected 201, got ${up.status}: ${JSON.stringify(up.json)}`);
        if (up.json.case_id !== caseId || up.json.name !== 'auth_system.log') {
          throw new Error('Metadata mismatch');
        }
        uploadedReadOnlyPath = String(up.json.readonly_path);
        return `Imported ${up.json.name} (${up.json.size} bytes) linked to ${caseId}`;
      }
    );

    // T2 — Hash integrity
    await runTest(
      'T2',
      'SHA-256 hash integrity & read-only lock',
      'Matching SHA-256 recorded and Verified (Read-Only)',
      async () => {
        const evResp = await fetch(`${baseUrl}/api/cases/${caseId}/evidence`);
        const evList = (await evResp.json()) as Array<Record<string, unknown>>;
        const ev = evList[0];
        if (!ev || ev.sha256 !== expectedAuthHash) {
          throw new Error(`Hash mismatch: ${ev?.sha256} vs ${expectedAuthHash}`);
        }
        if (ev.integrity_status !== 'Verified (Read-Only)') {
          throw new Error(`Unexpected integrity status: ${ev.integrity_status}`);
        }
        return `SHA-256 matched (${String(ev.sha256).slice(0, 16)}...) · ${ev.integrity_status}`;
      }
    );

    // T3 — Unsupported input
    await runTest(
      'T3',
      'Unsupported file type rejection (.exe)',
      'Clear HTTP 400 rejection; no false success',
      async () => {
        const exeBytes = fs.readFileSync(path.join(demoDir, 'unsupported_binary.exe'));
        const up = await httpMultipartUpload(baseUrl, caseId, 'unsupported_binary.exe', exeBytes);
        if (up.status !== 400) throw new Error(`Expected 400 rejection, got ${up.status}`);
        return `Rejected .exe with HTTP 400: "${up.json.detail}"`;
      }
    );

    // T4 — Corrupt input
    await runTest(
      'T4',
      'Corrupt input rejection (malformed .json)',
      'Safe HTTP 400 error; app remains responsive',
      async () => {
        const corruptBytes = fs.readFileSync(path.join(demoDir, 'corrupt_sample.json'));
        const up = await httpMultipartUpload(baseUrl, caseId, 'corrupt_sample.json', corruptBytes);
        if (up.status !== 400) throw new Error(`Expected 400 rejection, got ${up.status}`);
        const health = await fetch(`${baseUrl}/api/health`);
        if (!health.ok) throw new Error('App became unresponsive');
        return `Rejected corrupt JSON with HTTP 400: "${up.json.detail}"`;
      }
    );

    // Import reg, csv, raw for cross-evidence corroboration and full triage
    for (const fname of ['windows_persistence.reg', 'network_connections.csv', 'disk_sample.raw']) {
      const buf = fs.readFileSync(path.join(demoDir, fname));
      const r = await httpMultipartUpload(baseUrl, caseId, fname, buf);
      if (r.status !== 201) throw new Error(`Failed setup import for ${fname}`);
    }

    // Run analysis
    const analyzeResp = await fetch(`${baseUrl}/api/cases/${caseId}/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ examiner: 'Team Arun' }),
    });
    if (!analyzeResp.ok) throw new Error(`Analyze failed: ${analyzeResp.status}`);

    // T5 — IOC match
    await runTest(
      'T5',
      'Known IOC detection & source linking',
      'Findings include matched indicator and source file/offset',
      async () => {
        const fResp = await fetch(`${baseUrl}/api/cases/${caseId}/findings`);
        const findings = (await fResp.json()) as Array<Record<string, unknown>>;
        const iocFinding = findings.find((f) => String(f.artifact_value).includes('185.220.101.45'));
        if (!iocFinding) throw new Error('Expected finding for 185.220.101.45 not found');
        if (!iocFinding.source_path || !iocFinding.record_offset) {
          throw new Error('Missing source_path or record_offset');
        }
        return `Flagged 185.220.101.45 in ${iocFinding.source_path} (${iocFinding.record_offset})`;
      }
    );

    // T6 — Benign sample
    await runTest(
      'T6',
      'Benign sample evaluation',
      'Normal maintenance log produces zero High-severity alerts',
      async () => {
        const bCaseResp = await fetch(`${baseUrl}/api/cases`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ title: 'Benign Control Case', examiner: 'Team Arun' }),
        });
        const bCase = (await bCaseResp.json()) as { case_id: string };
        const benignBuf = fs.readFileSync(path.join(demoDir, 'benign_activity.log'));
        await httpMultipartUpload(baseUrl, bCase.case_id, 'benign_activity.log', benignBuf);
        await fetch(`${baseUrl}/api/cases/${bCase.case_id}/analyze`, { method: 'POST' });
        const fResp = await fetch(`${baseUrl}/api/cases/${bCase.case_id}/findings`);
        const findings = (await fResp.json()) as Array<{ severity: string }>;
        const highs = findings.filter((f) => f.severity === 'High');
        if (highs.length > 0) {
          throw new Error(`Benign log falsely triggered ${highs.length} High alerts`);
        }
        return `0 High-severity alerts across benign_activity.log (${findings.length} total findings)`;
      }
    );

    // T7 — Scoring
    await runTest(
      'T7',
      'Explainable score breakdown',
      'High-score finding exposes +40/+20/+15/+10/+15 breakdown & explanation',
      async () => {
        const fResp = await fetch(`${baseUrl}/api/cases/${caseId}/findings?severity=High`);
        const highs = (await fResp.json()) as Array<{
          score: number;
          score_breakdown: Array<{ factor: string; points: number; matched: boolean }>;
          explanation: string;
        }>;
        if (highs.length === 0) throw new Error('No High-severity findings found');
        const top = highs[0];
        if (!Array.isArray(top.score_breakdown) || top.score_breakdown.length !== 5 || !top.explanation) {
          throw new Error('Missing score_breakdown or explanation');
        }
        const matched = top.score_breakdown.filter((b) => b.matched).map((b) => `${b.factor}(+${b.points})`);
        return `Top score ${top.score}/100: ${matched.join(', ')}`;
      }
    );

    // T8 — Timeline
    await runTest(
      'T8',
      'Chronological timeline ordering',
      'Timestamped events sorted chronologically with source and time',
      async () => {
        const tResp = await fetch(`${baseUrl}/api/cases/${caseId}/timeline`);
        const data = (await tResp.json()) as {
          events: Array<{ event_time: string; source_path: string }>;
        };
        const dated = data.events.filter((e) => e.event_time !== 'UNKNOWN_TZ');
        if (dated.length < 5) throw new Error('Too few dated timeline events');
        for (let i = 1; i < dated.length; i++) {
          if (dated[i].event_time < dated[i - 1].event_time) {
            throw new Error(`Out-of-order timeline at index ${i}`);
          }
        }
        return `${dated.length} dated events ordered from ${dated[0].event_time} to ${dated[dated.length - 1].event_time}`;
      }
    );

    // T9 — PDF export
    await runTest(
      'T9',
      'PDF investigation report export',
      'Non-empty valid %PDF binary containing evidence/findings',
      async () => {
        const pResp = await fetch(`${baseUrl}/api/cases/${caseId}/export/pdf`);
        const arrBuf = await pResp.arrayBuffer();
        const buf = Buffer.from(arrBuf);
        if (buf.length < 1000 || buf.subarray(0, 4).toString('ascii') !== '%PDF') {
          throw new Error(`Invalid PDF output (size=${buf.length})`);
        }
        return `Generated valid %PDF document (${buf.length} bytes)`;
      }
    );

    // T10 — JSON/CSV export
    await runTest(
      'T10',
      'JSON and CSV structured exports',
      'Parseable JSON and valid CSV with key forensic fields',
      async () => {
        const jResp = await fetch(`${baseUrl}/api/cases/${caseId}/export/json`);
        const jsonObj = (await jResp.json()) as Record<string, unknown>;
        if (!jsonObj.tool_version || !Array.isArray(jsonObj.findings) || !jsonObj.forensic_disclaimer) {
          throw new Error('JSON report missing required forensic fields');
        }
        const cResp = await fetch(`${baseUrl}/api/cases/${caseId}/export/csv`);
        const csvText = await cResp.text();
        const lines = csvText.trim().split('\n');
        if (lines.length < 2 || !lines[0].includes('evidence_sha256')) {
          throw new Error('CSV report missing headers or finding rows');
        }
        return `JSON valid (${(jsonObj.findings as unknown[]).length} findings) & CSV valid (${lines.length} rows)`;
      }
    );

    // T11 — Audit trail
    await runTest(
      'T11',
      'Chain-of-custody audit trail',
      'Import, hash verification, analysis, and export actions recorded with timestamps',
      async () => {
        const aResp = await fetch(`${baseUrl}/api/cases/${caseId}/audit`);
        const events = (await aResp.json()) as Array<{ action: string; timestamp: string }>;
        const actions = new Set(events.map((e) => e.action));
        for (const reqAct of ['CASE_CREATED', 'EVIDENCE_IMPORTED', 'ANALYSIS_STARTED', 'ANALYSIS_COMPLETED', 'REPORT_EXPORTED']) {
          if (!actions.has(reqAct)) throw new Error(`Missing audit action ${reqAct}`);
        }
        return `Recorded ${events.length} chain-of-custody events covering full lifecycle`;
      }
    );

    // T12 — Source preservation
    await runTest(
      'T12',
      'Byte-for-byte source preservation',
      'Original read-only vault file SHA-256 unchanged after full analysis',
      async () => {
        const currentBytes = fs.readFileSync(uploadedReadOnlyPath);
        const currentHash = sha256Buffer(currentBytes);
        if (currentHash !== expectedAuthHash) {
          throw new Error(`Read-only vault file mutated! ${currentHash} != ${expectedAuthHash}`);
        }
        const stat = fs.statSync(uploadedReadOnlyPath);
        const modeOctal = (stat.mode & 0o777).toString(8);
        return `Byte-identical SHA-256 after analysis · POSIX mode 0${modeOctal}`;
      }
    );
  } finally {
    server.close();
    db.close();
    // Restore writable mode inside tmpRoot just for cleanup
    try {
      const roDir = path.join(vaultDir, 'readonly');
      if (fs.existsSync(roDir)) {
        for (const f of fs.readdirSync(roDir)) {
          fs.chmodSync(path.join(roDir, f), 0o644);
        }
      }
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
      // Ignore cleanup issues in temp folder
    }
  }

  return results;
}

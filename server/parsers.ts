import fs from 'node:fs';
import path from 'node:path';
import { splitCsvLine } from './ingestion.ts';
import { shannonEntropy, v4Fallback } from './utils.ts';
import type { ArtifactRecord, EvidenceRecord } from './types.ts';

const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;
const DOMAIN_REGEX = /\b(?:[a-zA-Z0-9-]+\.)+(?:test|invalid|com|net|org|io|ru|cn|xyz|top|info|biz|local)\b/gi;
const SHA256_REGEX = /\b[a-fA-F0-9]{64}\b/g;
const WIN_PATH_REGEX = /[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n\s]+\\)*[^\\/:*?"<>|\r\n\s]+/g;
const UNIX_SUSP_PATH_REGEX = /(?:\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)[a-zA-Z0-9._/-]+/g;
const ISO_TS_REGEX = /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/;

export function normalizeTimestamp(raw?: string | null): string {
  if (!raw || !raw.trim()) return 'UNKNOWN_TZ';
  const trimmed = raw.trim();
  const hasExplicitTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  const parsed = Date.parse(trimmed.replace(' ', 'T'));
  if (!Number.isNaN(parsed)) {
    if (hasExplicitTz) {
      return new Date(parsed).toISOString();
    }
    // Preserve missing timezone explicitly rather than silently assuming UTC
    return `${trimmed.replace(' ', 'T')} (UNKNOWN_TZ)`;
  }
  return 'UNKNOWN_TZ';
}

function makeArtifact(
  evidence: EvidenceRecord,
  type: string,
  value: string,
  rawRecord: string,
  recordOffset: string,
  eventTime: string
): ArtifactRecord {
  return {
    artifact_id: `ART-${v4Fallback().slice(0, 10).toUpperCase()}`,
    evidence_id: evidence.evidence_id,
    case_id: evidence.case_id,
    type,
    value: value.trim(),
    raw_record: rawRecord.slice(0, 800),
    source_path: evidence.name,
    record_offset: recordOffset,
    event_time: eventTime || 'UNKNOWN_TZ',
  };
}

function extractIndicatorsFromLine(
  evidence: EvidenceRecord,
  line: string,
  offsetLabel: string,
  eventTime: string,
  artifacts: ArtifactRecord[]
): void {
  const seenLocal = new Set<string>();
  const addUnique = (type: string, value: string) => {
    const key = `${type}::${value.toLowerCase()}`;
    if (!seenLocal.has(key)) {
      seenLocal.add(key);
      artifacts.push(makeArtifact(evidence, type, value, line, offsetLabel, eventTime));
    }
  };

  for (const ip of line.match(IPV4_REGEX) ?? []) {
    addUnique('ip_address', ip);
  }
  for (const dom of line.match(DOMAIN_REGEX) ?? []) {
    // Avoid capturing filenames like svchost_update.exe or auth_system.log as domains unless valid TLD
    if (!/\.(?:exe|dll|log|txt|csv|json|reg|raw|img|dd)$/i.test(dom)) {
      addUnique('domain', dom.toLowerCase());
    }
  }
  for (const h of line.match(SHA256_REGEX) ?? []) {
    addUnique('file_hash', h.toLowerCase());
  }
  for (const wp of line.match(WIN_PATH_REGEX) ?? []) {
    addUnique('process_execution', wp);
  }
  for (const up of line.match(UNIX_SUSP_PATH_REGEX) ?? []) {
    addUnique('process_execution', up);
  }
}

export function parseLogFile(evidence: EvidenceRecord, content: string): ArtifactRecord[] {
  const artifacts: ArtifactRecord[] = [];
  const lines = content.replace(/\r\n/g, '\n').split('\n');

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    if (!line) return;
    const offset = `Line ${idx + 1}`;
    const tsMatch = line.match(ISO_TS_REGEX);
    const eventTime = normalizeTimestamp(tsMatch ? tsMatch[0] : null);

    // Extract auth & process events explicitly
    const lower = line.toLowerCase();
    if (lower.includes('failed password') || lower.includes('failed login') || lower.includes('authentication failure')) {
      const ipMatch = line.match(IPV4_REGEX);
      const userMatch = line.match(/user(?:=|\s+)([a-zA-Z0-9._-]+)/i);
      const summary = `Failed auth${userMatch ? ` user=${userMatch[1]}` : ''}${ipMatch ? ` src=${ipMatch[0]}` : ''}`;
      artifacts.push(makeArtifact(evidence, 'auth_failed', summary, line, offset, eventTime));
    } else if (lower.includes('accepted') || lower.includes('logged in') || lower.includes('session opened')) {
      const ipMatch = line.match(IPV4_REGEX);
      const userMatch = line.match(/user(?:=|\s+)([a-zA-Z0-9._-]+)/i);
      const summary = `Accepted auth${userMatch ? ` user=${userMatch[1]}` : ''}${ipMatch ? ` src=${ipMatch[0]}` : ''}`;
      artifacts.push(makeArtifact(evidence, 'auth_success', summary, line, offset, eventTime));
    } else if (lower.includes('process') || lower.includes('exec') || lower.includes('scheduled_task') || lower.includes('service')) {
      artifacts.push(makeArtifact(evidence, 'system_event', line.slice(0, 140), line, offset, eventTime));
    }

    extractIndicatorsFromLine(evidence, line, offset, eventTime, artifacts);
  });

  return artifacts;
}

export function parseCsvFile(evidence: EvidenceRecord, content: string): ArtifactRecord[] {
  const artifacts: ArtifactRecord[] = [];
  const lines = content.replace(/\r\n/g, '\n').split('\n').filter((l) => l.trim().length > 0);
  if (lines.length < 2) return artifacts;

  const headers = splitCsvLine(lines[0]).map((h) => h.toLowerCase());

  for (let i = 1; i < lines.length; i++) {
    const rawLine = lines[i];
    const cols = splitCsvLine(rawLine);
    const rowObj: Record<string, string> = {};
    headers.forEach((h, idx) => {
      rowObj[h] = cols[idx] ?? '';
    });

    const offset = `Row ${i + 1}`;
    const rawTs = rowObj.timestamp || rowObj.time || rowObj.event_time || rowObj.date || '';
    const eventTime = normalizeTimestamp(rawTs);

    const destIp = rowObj.dest_ip || rowObj.dst_ip || rowObj.remote_ip || rowObj.ip || '';
    const destPort = rowObj.dest_port || rowObj.dst_port || rowObj.port || '';
    const domain = rowObj.domain || rowObj.query || rowObj.host || '';
    const processName = rowObj.process || rowObj.process_name || rowObj.image || '';
    const fileHash = rowObj.sha256 || rowObj.hash || '';
    const proto = rowObj.protocol || rowObj.action || 'CONN';

    if (destIp) {
      artifacts.push(
        makeArtifact(
          evidence,
          'network_connection',
          `${proto} -> ${destIp}${destPort ? `:${destPort}` : ''}${processName ? ` (${processName})` : ''}`,
          rawLine,
          offset,
          eventTime
        )
      );
      artifacts.push(makeArtifact(evidence, 'ip_address', destIp, rawLine, offset, eventTime));
    }
    if (domain && domain !== '-' && domain.includes('.')) {
      artifacts.push(makeArtifact(evidence, 'domain', domain.toLowerCase(), rawLine, offset, eventTime));
    }
    if (processName && processName !== '-') {
      artifacts.push(makeArtifact(evidence, 'process_execution', processName, rawLine, offset, eventTime));
    }
    if (fileHash && /^[a-fA-F0-9]{64}$/.test(fileHash)) {
      artifacts.push(makeArtifact(evidence, 'file_hash', fileHash.toLowerCase(), rawLine, offset, eventTime));
    }
  }

  return artifacts;
}

export function parseJsonFile(evidence: EvidenceRecord, content: string): ArtifactRecord[] {
  const artifacts: ArtifactRecord[] = [];
  const parsed = JSON.parse(content);
  const records: Array<Record<string, unknown>> = Array.isArray(parsed)
    ? parsed
    : Array.isArray((parsed as Record<string, unknown>).records)
      ? ((parsed as Record<string, unknown>).records as Array<Record<string, unknown>>)
      : Array.isArray((parsed as Record<string, unknown>).events)
        ? ((parsed as Record<string, unknown>).events as Array<Record<string, unknown>>)
        : [parsed as Record<string, unknown>];

  records.forEach((rec, idx) => {
    const rawStr = JSON.stringify(rec);
    const offset = `Record #${idx + 1}`;
    const rawTs = String(rec.timestamp || rec.event_time || rec.time || '');
    const eventTime = normalizeTimestamp(rawTs);

    if (rec.ip || rec.dest_ip || rec.src_ip) {
      artifacts.push(
        makeArtifact(
          evidence,
          'ip_address',
          String(rec.dest_ip || rec.ip || rec.src_ip),
          rawStr,
          offset,
          eventTime
        )
      );
    }
    if (rec.domain || rec.host) {
      artifacts.push(
        makeArtifact(evidence, 'domain', String(rec.domain || rec.host).toLowerCase(), rawStr, offset, eventTime)
      );
    }
    if (rec.sha256 || rec.hash) {
      artifacts.push(
        makeArtifact(evidence, 'file_hash', String(rec.sha256 || rec.hash).toLowerCase(), rawStr, offset, eventTime)
      );
    }
    if (rec.process || rec.path || rec.command) {
      artifacts.push(
        makeArtifact(
          evidence,
          'process_execution',
          String(rec.process || rec.path || rec.command),
          rawStr,
          offset,
          eventTime
        )
      );
    }
    extractIndicatorsFromLine(evidence, rawStr, offset, eventTime, artifacts);
  });

  return artifacts;
}

export function parseRegistryFile(evidence: EvidenceRecord, content: string): ArtifactRecord[] {
  const artifacts: ArtifactRecord[] = [];
  const lines = content.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').split('\n');

  let currentKey = '';
  let currentKeyLine = 1;
  let lastTimestamp = 'UNKNOWN_TZ';

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    if (!line) return;
    const lineNum = idx + 1;

    // Optional forensic export comment timestamp e.g. "; LastWriteTime: 2026-12-03T12:14:00Z"
    if (line.startsWith(';')) {
      const tsMatch = line.match(ISO_TS_REGEX);
      if (tsMatch) {
        lastTimestamp = normalizeTimestamp(tsMatch[0]);
      }
      return;
    }

    if (line.startsWith('[') && line.endsWith(']')) {
      currentKey = line.slice(1, -1);
      currentKeyLine = lineNum;
      const isPersistence = /\\(?:Run|RunOnce|Services|Winlogon|Scheduled|Tasks)\b/i.test(currentKey);
      if (isPersistence) {
        artifacts.push(
          makeArtifact(
            evidence,
            'registry_persistence',
            currentKey,
            line,
            `Line ${lineNum}`,
            lastTimestamp
          )
        );
      } else {
        artifacts.push(
          makeArtifact(
            evidence,
            'registry_key',
            currentKey,
            line,
            `Line ${lineNum}`,
            lastTimestamp
          )
        );
      }
      return;
    }

    if (currentKey && line.includes('=')) {
      const offset = `Line ${lineNum} (Key Line ${currentKeyLine})`;
      const isPersistence = /\\(?:Run|RunOnce|Services|Winlogon|Scheduled|Tasks)\b/i.test(currentKey);
      const cleanedVal = line.replace(/\\\\/g, '\\');

      if (isPersistence) {
        artifacts.push(
          makeArtifact(
            evidence,
            'registry_persistence',
            `${currentKey} -> ${cleanedVal}`,
            `${currentKey} | ${cleanedVal}`,
            offset,
            lastTimestamp
          )
        );
      }
      extractIndicatorsFromLine(evidence, cleanedVal, offset, lastTimestamp, artifacts);
    }
  });

  return artifacts;
}

export function parseRawDiskImage(evidence: EvidenceRecord, buffer: Buffer): ArtifactRecord[] {
  const artifacts: ArtifactRecord[] = [];
  const entropy = shannonEntropy(buffer);

  // Check MBR signature 0x55AA at offset 510 (0x01FE)
  const hasMbr = buffer.length >= 512 && buffer[510] === 0x55 && buffer[511] === 0xaa;
  // Check GPT header "EFI PART" at offset 512 (0x0200)
  const hasGpt =
    buffer.length >= 520 && buffer.subarray(512, 520).toString('ascii') === 'EFI PART';
  const magicHex = buffer.subarray(0, Math.min(8, buffer.length)).toString('hex').toUpperCase();

  const headerSummary = `RAW Image ${buffer.length}B | Magic=0x${magicHex} | MBR=${hasMbr ? '0x55AA' : 'No'} | GPT=${hasGpt ? 'Yes' : 'No'} | Entropy=${entropy}`;
  artifacts.push(
    makeArtifact(
      evidence,
      'disk_image_header',
      headerSummary,
      headerSummary,
      hasMbr ? 'Byte 0x01FE' : 'Byte 0x0000',
      'UNKNOWN_TZ'
    )
  );

  // Extract printable ASCII strings >= 6 bytes with exact hex byte offset
  let runStart = -1;
  let chars: number[] = [];

  const flushString = (startOffset: number, bufChars: number[]) => {
    if (bufChars.length < 6) return;
    const str = Buffer.from(bufChars).toString('ascii').trim();
    if (!str) return;
    const hexOffset = `Byte 0x${startOffset.toString(16).toUpperCase().padStart(4, '0')}`;

    const hasIp = IPV4_REGEX.test(str);
    IPV4_REGEX.lastIndex = 0;
    const hasDomain = DOMAIN_REGEX.test(str);
    DOMAIN_REGEX.lastIndex = 0;
    const hasPath = WIN_PATH_REGEX.test(str) || UNIX_SUSP_PATH_REGEX.test(str);
    WIN_PATH_REGEX.lastIndex = 0;
    UNIX_SUSP_PATH_REGEX.lastIndex = 0;
    const hasHash = SHA256_REGEX.test(str);
    SHA256_REGEX.lastIndex = 0;
    const hasExecName = /\b[a-zA-Z0-9._-]+\.(?:exe|dll|ps1|bat|sh)\b/i.test(str);

    if (hasIp || hasDomain || hasPath || hasHash || hasExecName) {
      extractIndicatorsFromLine(evidence, str, hexOffset, 'UNKNOWN_TZ', artifacts);
      if (hasExecName && !hasPath) {
        const exeMatch = str.match(/\b[a-zA-Z0-9._-]+\.(?:exe|dll|ps1|bat|sh)\b/i);
        if (exeMatch) {
          artifacts.push(
            makeArtifact(evidence, 'disk_string_ioc', exeMatch[0], str, hexOffset, 'UNKNOWN_TZ')
          );
        }
      }
    }
  };

  for (let i = 0; i < buffer.length; i++) {
    const b = buffer[i];
    if (b >= 0x20 && b <= 0x7e) {
      if (runStart === -1) runStart = i;
      chars.push(b);
    } else {
      if (runStart !== -1) {
        flushString(runStart, chars);
        runStart = -1;
        chars = [];
      }
    }
  }
  if (runStart !== -1) {
    flushString(runStart, chars);
  }

  return artifacts;
}

export function parseEvidenceWorkingCopy(evidence: EvidenceRecord): ArtifactRecord[] {
  const workingPath = evidence.working_path;
  if (!workingPath || !fs.existsSync(workingPath)) {
    throw new Error(`Working copy missing for evidence "${evidence.name}".`);
  }
  const ext = path.extname(evidence.name).toLowerCase();
  if (ext === '.raw' || ext === '.img' || ext === '.dd') {
    const buffer = fs.readFileSync(workingPath);
    return parseRawDiskImage(evidence, buffer);
  }
  const content = fs.readFileSync(workingPath, 'utf8');
  if (ext === '.log' || ext === '.txt') {
    return parseLogFile(evidence, content);
  }
  if (ext === '.csv') {
    return parseCsvFile(evidence, content);
  }
  if (ext === '.json') {
    return parseJsonFile(evidence, content);
  }
  if (ext === '.reg') {
    return parseRegistryFile(evidence, content);
  }
  return [];
}

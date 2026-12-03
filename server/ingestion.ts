import fs from 'node:fs';
import path from 'node:path';
import { sha256Buffer, v4Fallback } from './utils.ts';

export const ALLOWED_EXTENSIONS = new Set([
  '.log',
  '.txt',
  '.csv',
  '.json',
  '.reg',
  '.raw',
  '.img',
  '.dd',
]);

export const MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024; // 50 MB

export class ValidationError extends Error {
  public readonly statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.statusCode = statusCode;
  }
}

export function sanitizeFilename(rawFilename: string): string {
  const base = path.basename(rawFilename || '').trim();
  if (!base || base === '.' || base === '..') {
    throw new ValidationError('Invalid filename: empty or path traversal detected.');
  }
  // Whitelist safe characters
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_');
  if (!cleaned || cleaned.startsWith('..')) {
    throw new ValidationError('Invalid filename after sanitization.');
  }
  return cleaned;
}

export function inferEvidenceType(ext: string): string {
  switch (ext.toLowerCase()) {
    case '.log':
    case '.txt':
      return 'System/Auth Log';
    case '.csv':
      return 'Network/Process CSV';
    case '.json':
      return 'Structured JSON Record';
    case '.reg':
      return 'Windows Registry Export';
    case '.raw':
    case '.img':
    case '.dd':
      return 'Raw Disk Image';
    default:
      return 'Unknown';
  }
}

export function validateEvidenceInput(rawFilename: string, buffer: Buffer): {
  safeName: string;
  ext: string;
  evidenceType: string;
} {
  if (!rawFilename) {
    throw new ValidationError('Missing filename in evidence upload.');
  }
  if (rawFilename.includes('..') || rawFilename.includes('/') || rawFilename.includes('\\')) {
    // Allow normal client path prefixes only if basename is clean, but reject explicit traversal attempts
    if (rawFilename.includes('..')) {
      throw new ValidationError('Path traversal sequence ("..") rejected for forensic safety.');
    }
  }

  const safeName = sanitizeFilename(rawFilename);
  const ext = path.extname(safeName).toLowerCase();

  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new ValidationError(
      `Unsupported file extension "${ext || '(none)'}". Allowed evidence formats: ${Array.from(ALLOWED_EXTENSIONS).join(', ')}.`
    );
  }

  if (!buffer || buffer.length === 0) {
    throw new ValidationError(`Evidence file "${safeName}" is empty (0 bytes). Empty evidence is rejected.`);
  }

  if (buffer.length > MAX_FILE_SIZE_BYTES) {
    throw new ValidationError(
      `Evidence file "${safeName}" exceeds the 50 MB limit (${(buffer.length / (1024 * 1024)).toFixed(2)} MB).`
    );
  }

  // Format-specific structural validation to reject corrupt or spoofed files safely
  if (ext === '.json') {
    const text = buffer.toString('utf8').trim();
    if (!text) {
      throw new ValidationError(`Corrupt JSON evidence "${safeName}": file contains only whitespace.`);
    }
    try {
      const parsed = JSON.parse(text);
      if (parsed === null || (typeof parsed !== 'object' && !Array.isArray(parsed))) {
        throw new ValidationError(`Invalid JSON structure in "${safeName}": expected JSON object or array.`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Syntax error';
      throw new ValidationError(`Malformed JSON evidence "${safeName}": ${msg}`);
    }
  } else if (ext === '.csv') {
    const text = buffer.toString('utf8').replace(/\r\n/g, '\n').trim();
    const lines = text.split('\n').filter((l) => l.trim().length > 0);
    if (lines.length < 2) {
      throw new ValidationError(
        `Malformed CSV evidence "${safeName}": must contain a header row and at least one data record.`
      );
    }
    const headerCols = splitCsvLine(lines[0]).length;
    if (headerCols < 2) {
      throw new ValidationError(`Malformed CSV evidence "${safeName}": expected comma-separated columns.`);
    }
    for (let i = 1; i < lines.length; i++) {
      const cols = splitCsvLine(lines[i]).length;
      if (cols !== headerCols) {
        throw new ValidationError(
          `Malformed CSV evidence "${safeName}" at line ${i + 1}: expected ${headerCols} columns, found ${cols}.`
        );
      }
    }
  } else if (ext === '.reg') {
    const text = buffer.toString('utf8').replace(/^\uFEFF/, '');
    if (!text.includes('[') || !text.includes(']')) {
      throw new ValidationError(
        `Malformed Windows Registry export "${safeName}": missing valid registry key brackets [HKEY_...].`
      );
    }
  } else if (ext === '.log' || ext === '.txt') {
    // Reject obvious executable headers masquerading as text logs
    if (buffer.length >= 2 && buffer[0] === 0x4d && buffer[1] === 0x5a) {
      throw new ValidationError(`Rejected binary PE executable masquerading as "${safeName}".`);
    }
    if (buffer.length >= 4 && buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) {
      throw new ValidationError(`Rejected binary ELF executable masquerading as "${safeName}".`);
    }
  }

  return {
    safeName,
    ext,
    evidenceType: inferEvidenceType(ext),
  };
}

export function splitCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current.trim());
  return result;
}

export function preserveEvidenceFiles(
  caseId: string,
  safeName: string,
  buffer: Buffer,
  vaultRoot: string
): {
  sha256: string;
  readonlyPath: string;
  workingPath: string;
} {
  const readonlyDir = path.join(vaultRoot, 'readonly');
  const workingDir = path.join(vaultRoot, 'working');
  fs.mkdirSync(readonlyDir, { recursive: true });
  fs.mkdirSync(workingDir, { recursive: true });

  const uid = v4Fallback().slice(0, 8);
  const storedName = `${caseId}_${uid}_${safeName}`;
  const readonlyPath = path.join(readonlyDir, storedName);
  const workingPath = path.join(workingDir, storedName);

  const sha256 = sha256Buffer(buffer);

  // Write original evidence bytes and lock permissions to 0o444 (read-only)
  fs.writeFileSync(readonlyPath, buffer);
  fs.chmodSync(readonlyPath, 0o444);

  // Copy to working directory for safe isolated parsing
  fs.writeFileSync(workingPath, buffer);
  fs.chmodSync(workingPath, 0o644);

  return { sha256, readonlyPath, workingPath };
}

export function verifyReadOnlyEvidenceIntegrity(
  readonlyPath: string,
  expectedSha256: string
): {
  postScanSha256: string;
  integrityStatus: 'Verified (Read-Only)' | 'INTEGRITY MISMATCH';
} {
  if (!fs.existsSync(readonlyPath)) {
    return {
      postScanSha256: 'MISSING_FILE',
      integrityStatus: 'INTEGRITY MISMATCH',
    };
  }
  const currentBytes = fs.readFileSync(readonlyPath);
  const postScanSha256 = sha256Buffer(currentBytes);
  return {
    postScanSha256,
    integrityStatus: postScanSha256 === expectedSha256 ? 'Verified (Read-Only)' : 'INTEGRITY MISMATCH',
  };
}

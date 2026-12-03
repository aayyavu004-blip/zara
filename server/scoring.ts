import { ML_ADVISORY_DISCLAIMER } from './database.ts';
import { isPrivateOrReservedIp, sha256String, shannonEntropy, v4Fallback } from './utils.ts';
import type {
  ArtifactRecord,
  FindingRecord,
  IocRecord,
  MlFeatures,
  ScoreFactor,
  SeverityLevel,
} from './types.ts';

// Deterministic PRNG (Mulberry32) for reproducible Isolation Forest (random_state=42)
function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface IsoNode {
  splitFeature: number;
  splitValue: number;
  left: IsoNode | null;
  right: IsoNode | null;
  size: number;
}

function cFactor(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n;
}

function buildIsoTree(
  points: number[][],
  height: number,
  maxHeight: number,
  rng: () => number
): IsoNode {
  if (height >= maxHeight || points.length <= 1) {
    return { splitFeature: -1, splitValue: 0, left: null, right: null, size: points.length };
  }
  const numFeatures = points[0].length;
  const featureOrder = Array.from({ length: numFeatures }, (_, i) => i);
  // Shuffle featureOrder deterministically
  for (let i = featureOrder.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = featureOrder[i];
    featureOrder[i] = featureOrder[j];
    featureOrder[j] = tmp;
  }

  for (const feat of featureOrder) {
    let min = Infinity;
    let max = -Infinity;
    for (const p of points) {
      if (p[feat] < min) min = p[feat];
      if (p[feat] > max) max = p[feat];
    }
    if (max > min) {
      const splitValue = min + rng() * (max - min);
      const leftPts: number[][] = [];
      const rightPts: number[][] = [];
      for (const p of points) {
        if (p[feat] < splitValue) leftPts.push(p);
        else rightPts.push(p);
      }
      if (leftPts.length > 0 && rightPts.length > 0) {
        return {
          splitFeature: feat,
          splitValue,
          left: buildIsoTree(leftPts, height + 1, maxHeight, rng),
          right: buildIsoTree(rightPts, height + 1, maxHeight, rng),
          size: points.length,
        };
      }
    }
  }

  return { splitFeature: -1, splitValue: 0, left: null, right: null, size: points.length };
}

function pathLength(point: number[], node: IsoNode, currentDepth: number): number {
  if (node.left === null || node.right === null || node.splitFeature === -1) {
    return currentDepth + cFactor(node.size);
  }
  if (point[node.splitFeature] < node.splitValue) {
    return pathLength(point, node.left, currentDepth + 1);
  }
  return pathLength(point, node.right, currentDepth + 1);
}

export function runIsolationForestScoring(
  featuresList: MlFeatures[],
  contamination = 0.15,
  seed = 42
): Array<{ ml_score: number; ml_is_anomaly: boolean }> {
  const n = featuresList.length;
  if (n === 0) return [];

  const matrix = featuresList.map((f) => [
    f.hour_of_day,
    f.path_depth,
    f.source_event_count,
    f.is_external_ip,
    f.shannon_entropy,
  ]);

  if (n < 5) {
    // Statistical z-score fallback for small sample sizes (< 5 artifacts)
    const numFeatures = 5;
    const means = new Array(numFeatures).fill(0);
    const stds = new Array(numFeatures).fill(0);
    for (const row of matrix) {
      for (let j = 0; j < numFeatures; j++) means[j] += row[j] / n;
    }
    for (const row of matrix) {
      for (let j = 0; j < numFeatures; j++) stds[j] += (row[j] - means[j]) ** 2 / n;
    }
    for (let j = 0; j < numFeatures; j++) stds[j] = Math.sqrt(stds[j]) || 1;

    return matrix.map((row) => {
      let maxZ = 0;
      for (let j = 0; j < numFeatures; j++) {
        const z = Math.abs(row[j] - means[j]) / stds[j];
        if (z > maxZ) maxZ = z;
      }
      const score = Number((1 / (1 + Math.exp(-(maxZ - 1.5)))).toFixed(2));
      return {
        ml_score: score,
        ml_is_anomaly: score >= 0.65,
      };
    });
  }

  const rng = createRng(seed);
  const nEstimators = 50;
  const sampleSize = Math.min(256, n);
  const maxHeight = Math.ceil(Math.log2(sampleSize));
  const trees: IsoNode[] = [];

  for (let t = 0; t < nEstimators; t++) {
    // Deterministic Fisher-Yates subsample
    const indices = Array.from({ length: n }, (_, i) => i);
    for (let i = indices.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      const tmp = indices[i];
      indices[i] = indices[j];
      indices[j] = tmp;
    }
    const sample = indices.slice(0, sampleSize).map((idx) => matrix[idx]);
    trees.push(buildIsoTree(sample, 0, maxHeight, rng));
  }

  const normFactor = cFactor(sampleSize);
  const rawScores = matrix.map((point) => {
    let totalPath = 0;
    for (const tree of trees) {
      totalPath += pathLength(point, tree, 0);
    }
    const avgPath = totalPath / trees.length;
    const anomalyScore = normFactor > 0 ? Math.pow(2, -avgPath / normFactor) : 0.5;
    return Number(Math.min(1, Math.max(0, anomalyScore)).toFixed(2));
  });

  // Determine threshold based on contamination (top 15%, minimum 0.56)
  const sorted = [...rawScores].sort((a, b) => b - a);
  const cutoffIdx = Math.max(0, Math.floor(n * contamination) - 1);
  const threshold = Math.max(0.56, sorted[cutoffIdx] ?? 0.6);

  return rawScores.map((s) => ({
    ml_score: s,
    ml_is_anomaly: s >= threshold,
  }));
}

function extractHour(eventTime: string): number {
  if (!eventTime || eventTime === 'UNKNOWN_TZ') return -1;
  const match = eventTime.match(/T(\d{2}):/);
  return match ? Number(match[1]) : -1;
}

function extractKeyToken(artifact: ArtifactRecord): string {
  const val = artifact.value.toLowerCase();
  // Extract basename of executable path for cross-evidence corroboration
  const exeMatch = val.match(/([a-z0-9._-]+\.(?:exe|dll|ps1|bat|sh))/i);
  if (exeMatch) return exeMatch[1].toLowerCase();
  const ipMatch = val.match(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/);
  if (ipMatch) return ipMatch[0];
  return val;
}

export function evaluateCaseArtifacts(
  caseId: string,
  artifacts: ArtifactRecord[],
  iocs: IocRecord[]
): FindingRecord[] {
  if (artifacts.length === 0) return [];

  // 1. Precompute cross-evidence corroboration & frequency counts
  const tokenEvidenceMap = new Map<string, Set<string>>();
  const valueCountMap = new Map<string, number>();
  const failedAuthByKey = new Map<string, number[]>();
  const outboundConnByIp = new Map<string, number>();

  for (const art of artifacts) {
    const token = extractKeyToken(art);
    if (!tokenEvidenceMap.has(token)) {
      tokenEvidenceMap.set(token, new Set<string>());
    }
    tokenEvidenceMap.get(token)!.add(art.evidence_id);

    const valLower = art.value.toLowerCase();
    valueCountMap.set(valLower, (valueCountMap.get(valLower) ?? 0) + 1);

    if (art.type === 'auth_failed') {
      const ipMatch = art.raw_record.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      const key = ipMatch ? ipMatch[0] : art.value;
      const parsedMs = Date.parse(art.event_time.replace(' (UNKNOWN_TZ)', ''));
      const ts = Number.isNaN(parsedMs) ? 0 : parsedMs;
      if (!failedAuthByKey.has(key)) failedAuthByKey.set(key, []);
      failedAuthByKey.get(key)!.push(ts);
    }

    if (art.type === 'network_connection') {
      const ipMatch = art.value.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      if (ipMatch && !isPrivateOrReservedIp(ipMatch[0])) {
        outboundConnByIp.set(ipMatch[0], (outboundConnByIp.get(ipMatch[0]) ?? 0) + 1);
      }
    }
  }

  // Determine burst IPs (>= 5 failed auths within 5 minutes, or >= 5 repeated external outbound connections)
  const burstTokens = new Set<string>();
  for (const [key, timestamps] of failedAuthByKey.entries()) {
    if (timestamps.length >= 5) {
      const sorted = [...timestamps].sort((a, b) => a - b);
      for (let i = 0; i <= sorted.length - 5; i++) {
        if (sorted[i + 4] - sorted[i] <= 5 * 60 * 1000) {
          burstTokens.add(key.toLowerCase());
          break;
        }
      }
    }
  }
  for (const [ip, count] of outboundConnByIp.entries()) {
    if (count >= 5) {
      burstTokens.add(ip.toLowerCase());
    }
  }
  for (const [val, count] of valueCountMap.entries()) {
    if (count >= 5 && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(val) && !isPrivateOrReservedIp(val)) {
      burstTokens.add(val);
    }
  }

  // 2. Compute ML Features for all artifacts & run Isolation Forest
  const mlFeaturesList: MlFeatures[] = artifacts.map((art) => {
    const ipMatch = art.value.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    const isExtIp = ipMatch && !isPrivateOrReservedIp(ipMatch[0]) ? 1 : 0;
    const pathDepth = (art.value.match(/[\\/]/g) ?? []).length;
    return {
      hour_of_day: extractHour(art.event_time),
      path_depth: pathDepth,
      source_event_count: valueCountMap.get(art.value.toLowerCase()) ?? 1,
      is_external_ip: isExtIp,
      shannon_entropy: shannonEntropy(art.value),
    };
  });

  const mlResults = runIsolationForestScoring(mlFeaturesList, 0.15, 42);

  // 3. Evaluate Deterministic Explainable Rules per artifact
  const findings: FindingRecord[] = [];
  const createdAt = new Date().toISOString();

  artifacts.forEach((art, idx) => {
    const valLower = art.value.toLowerCase();
    const rawLower = art.raw_record.toLowerCase();
    const token = extractKeyToken(art);

    // Factor 1: Known IOC Match (+40)
    const matchedIoc = iocs.find((ioc) => {
      const iocVal = ioc.value.toLowerCase();
      if (valLower === iocVal) return true;
      if (ioc.indicator_type === 'filename' || ioc.indicator_type === 'path') {
        return valLower.includes(iocVal) || token === iocVal;
      }
      if (art.type === 'registry_persistence' || art.type === 'network_connection' || art.type === 'auth_failed' || art.type === 'auth_success') {
        return valLower.includes(iocVal);
      }
      return false;
    });

    // Factor 2: Persistence-Related Artifact (+20)
    const isPersistence =
      art.type === 'registry_persistence' ||
      /\\(?:run|runonce|services|winlogon)\\|scheduled_task|startup/i.test(rawLower);

    // Factor 3: Unusual Event Frequency (+15)
    let isBurst = burstTokens.has(valLower) || burstTokens.has(token);
    if (!isBurst && (art.type === 'auth_failed' || art.type === 'network_connection')) {
      for (const bTok of burstTokens) {
        if (valLower.includes(bTok) || rawLower.includes(bTok)) {
          isBurst = true;
          break;
        }
      }
    }

    // Factor 4: Rare or Unexpected Location (+10)
    const isRareLocation =
      /(?:\\temp\\|\\appdata\\local\\temp\\|\\users\\public\\|\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/i.test(
        art.value
      ) ||
      /(?:\\temp\\|\\appdata\\local\\temp\\|\\users\\public\\|\/tmp\/|\/dev\/shm\/|\/var\/tmp\/)/i.test(
        art.raw_record
      );

    // Factor 5: Corroborating Evidence (+15)
    const distinctEvidence = tokenEvidenceMap.get(token)?.size ?? 1;
    const isCorroborated = distinctEvidence >= 2 && (Boolean(matchedIoc) || isPersistence || isBurst || isRareLocation);

    const anyDeterministicMatch = Boolean(matchedIoc) || isPersistence || isBurst || isRareLocation;

    const ml = mlResults[idx];
    const mlFeat = mlFeaturesList[idx];

    // Do not create noisy alerts on completely benign activity (score 0 and not ML anomaly)
    if (!anyDeterministicMatch && !ml.ml_is_anomaly) {
      return;
    }

    // Also avoid flagging plain internal/normal log lines solely as ML anomalies unless score >= 0.62 and non-private
    if (!anyDeterministicMatch && ml.ml_is_anomaly) {
      if (art.type === 'system_event' || art.type === 'auth_success' || art.type === 'disk_image_header') {
        // Keep benign maintenance logs free of spurious alerts unless suspicious indicators appear
        if (mlFeat.is_external_ip === 0 && !isRareLocation) {
          return;
        }
      }
    }

    const breakdown: ScoreFactor[] = [
      {
        factor: 'Known IOC Match',
        points: matchedIoc ? 40 : 0,
        matched: Boolean(matchedIoc),
        reason: matchedIoc
          ? `Matched ${matchedIoc.ioc_id} (${matchedIoc.indicator_type}: ${matchedIoc.value}) from ${matchedIoc.source}.`
          : 'No exact match against local indicator list.',
      },
      {
        factor: 'Persistence-Related Artifact',
        points: isPersistence ? 20 : 0,
        matched: isPersistence,
        reason: isPersistence
          ? 'Artifact references startup, Run/RunOnce registry key, service, or scheduled execution mechanism.'
          : 'No persistence mechanism detected.',
      },
      {
        factor: 'Unusual Event Frequency',
        points: isBurst ? 15 : 0,
        matched: isBurst,
        reason: isBurst
          ? 'Repeated burst activity (>= 5 failed auth events within 5 minutes or >= 5 external outbound connections).'
          : 'Event frequency within normal baseline.',
      },
      {
        factor: 'Rare or Unexpected Location',
        points: isRareLocation ? 10 : 0,
        matched: isRareLocation,
        reason: isRareLocation
          ? 'Path references uncommon execution directory (Temp, Users\\Public, /tmp, or /dev/shm).'
          : 'No suspicious execution directory observed.',
      },
      {
        factor: 'Corroborating Evidence',
        points: isCorroborated ? 15 : 0,
        matched: isCorroborated,
        reason: isCorroborated
          ? `Independently observed across ${distinctEvidence} distinct evidence files in this case.`
          : 'Observed in a single evidence source.',
      },
    ];

    const score = Math.min(
      100,
      breakdown.reduce((sum, item) => sum + item.points, 0)
    );

    const severity: SeverityLevel = score >= 70 ? 'High' : score >= 40 ? 'Medium' : 'Low';

    let ruleId = 'ACT-ML-ADVISORY';
    let ruleName = 'Advisory ML Statistical Outlier';
    if (matchedIoc && isPersistence) {
      ruleId = 'ACT-RULE-IOC-PERSIST';
      ruleName = 'Known IOC in Persistence Mechanism';
    } else if (matchedIoc) {
      ruleId = `ACT-RULE-IOC-${matchedIoc.ioc_id}`;
      ruleName = `Known IOC Match (${matchedIoc.indicator_type.toUpperCase()})`;
    } else if (isPersistence) {
      ruleId = 'ACT-RULE-PERSISTENCE';
      ruleName = 'Suspicious Persistence Entry';
    } else if (isBurst) {
      ruleId = 'ACT-RULE-BURST';
      ruleName = 'High-Frequency Auth/Network Burst';
    } else if (isRareLocation) {
      ruleId = 'ACT-RULE-RARE-PATH';
      ruleName = 'Execution from Unexpected Path';
    }

    const matchedReasons = breakdown.filter((b) => b.matched).map((b) => `${b.factor} (+${b.points})`);
    const explanation =
      matchedReasons.length > 0
        ? `Triggered ${ruleName} [Score ${score}/100]: ${matchedReasons.join('; ')}. Requires investigator verification.`
        : `No deterministic IOC/heuristic rule matched (Score 0/100); surfaced purely as an advisory Isolation Forest statistical outlier (ML score ${ml.ml_score.toFixed(2)}).`;

    const dedup_key = sha256String(`${art.evidence_id}:${ruleId}:${art.record_offset}:${art.value}`);

    findings.push({
      finding_id: `FND-${v4Fallback().slice(0, 10).toUpperCase()}`,
      dedup_key,
      artifact_id: art.artifact_id,
      evidence_id: art.evidence_id,
      case_id: caseId,
      rule_id: ruleId,
      rule_name: ruleName,
      severity,
      score,
      score_breakdown: breakdown,
      explanation,
      ml_score: ml.ml_score,
      ml_is_anomaly: ml.ml_is_anomaly,
      ml_features: mlFeat,
      ml_disclaimer: ML_ADVISORY_DISCLAIMER,
      review_status: 'Needs Review',
      examiner_notes: '',
      created_at: createdAt,
      artifact_type: art.type,
      artifact_value: art.value,
      raw_record: art.raw_record,
      source_path: art.source_path,
      record_offset: art.record_offset,
      event_time: art.event_time,
    });
  });

  return findings;
}

import React, { useEffect, useState } from 'react';
import { X, ShieldAlert, Cpu, FileSearch, CheckCircle2 } from 'lucide-react';
import type { FindingRecord, ReviewStatus } from '../types.ts';

interface FindingModalProps {
  finding: FindingRecord | null;
  examinerName: string;
  onClose: () => void;
  onSaveReview: (
    findingId: string,
    reviewStatus: ReviewStatus,
    examinerNotes: string
  ) => Promise<void>;
}

const REVIEW_OPTIONS: ReviewStatus[] = [
  'Needs Review',
  'Confirmed',
  'Dismissed',
  'False Positive',
];

export function FindingModal({
  finding,
  examinerName,
  onClose,
  onSaveReview,
}: FindingModalProps) {
  const [status, setStatus] = useState<ReviewStatus>('Needs Review');
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    if (finding) {
      setStatus(finding.review_status);
      setNotes(finding.examiner_notes || '');
      setSavedNotice(false);
    }
  }, [finding]);

  if (!finding) return null;

  const handleSave = async () => {
    setSaving(true);
    setSavedNotice(false);
    try {
      await onSaveReview(finding.finding_id, status, notes);
      setSavedNotice(true);
    } finally {
      setSaving(false);
    }
  };

  const severityColor =
    finding.severity === 'High'
      ? 'text-red-400 border-red-500/40 bg-red-500/10'
      : finding.severity === 'Medium'
        ? 'text-amber-400 border-amber-500/40 bg-amber-500/10'
        : 'text-sky-400 border-sky-500/40 bg-sky-500/10';

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="finding-modal-title"
    >
      <div className="w-full max-w-2xl bg-slate-900 border-l border-slate-800 h-full overflow-y-auto flex flex-col">
        {/* Header */}
        <div className="sticky top-0 z-10 bg-slate-900/95 backdrop-blur-xs border-b border-slate-800 px-6 py-4 flex items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs font-mono text-slate-400 mb-1">
              <span>{finding.finding_id}</span>
              <span aria-hidden="true">·</span>
              <span>{finding.rule_id}</span>
              <span aria-hidden="true">·</span>
              <span className={`px-2 py-0.5 rounded border text-xs font-medium ${severityColor}`}>
                {finding.severity} ({finding.score}/100)
              </span>
            </div>
            <h2 id="finding-modal-title" className="text-lg font-semibold text-slate-100 truncate">
              {finding.rule_name}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-2 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg transition-colors"
            aria-label="Close finding details"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-6 flex-1">
          {/* Section A: Observed Fact */}
          <section className="space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <FileSearch className="w-4 h-4 text-sky-400" />
              <span>Section A — Observed Fact (Raw Evidence Reference)</span>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <div className="text-slate-400 mb-0.5">Source File & Offset</div>
                  <div className="font-mono text-slate-100">
                    {finding.source_path} · {finding.record_offset}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400 mb-0.5">Event Timestamp</div>
                  <div className="font-mono text-slate-100">{finding.event_time}</div>
                </div>
                <div>
                  <div className="text-slate-400 mb-0.5">Artifact Type</div>
                  <div className="font-mono text-slate-200">{finding.artifact_type}</div>
                </div>
                <div>
                  <div className="text-slate-400 mb-0.5">Extracted Indicator</div>
                  <div className="font-mono text-sky-300 break-all">{finding.artifact_value}</div>
                </div>
              </div>
              <div>
                <div className="text-slate-400 mb-1">Exact Observed Record</div>
                <pre className="font-mono text-[11px] leading-relaxed text-slate-200 bg-slate-900 border border-slate-800 rounded p-3 overflow-x-auto whitespace-pre-wrap break-all">
                  {finding.raw_record}
                </pre>
              </div>
            </div>
          </section>

          {/* Section B: Explainable Score Breakdown */}
          <section className="space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                <span>Section B — Explainable Prioritization Score Breakdown</span>
              </div>
              <span className="font-mono text-sm font-semibold text-slate-100">
                Total: {finding.score} / 100
              </span>
            </div>
            <div className="border border-slate-800 rounded-lg overflow-hidden">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 px-3 font-medium">Scoring Factor</th>
                    <th className="py-2.5 px-3 font-medium text-right w-20">Points</th>
                    <th className="py-2.5 px-3 font-medium">Deterministic Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 bg-slate-900">
                  {finding.score_breakdown.map((factor) => (
                    <tr
                      key={factor.factor}
                      className={factor.matched ? 'bg-slate-800/40' : 'opacity-60'}
                    >
                      <td className="py-2.5 px-3 font-medium text-slate-200">
                        {factor.factor}
                      </td>
                      <td
                        className={`py-2.5 px-3 font-mono text-right font-semibold ${
                          factor.matched ? 'text-emerald-400' : 'text-slate-500'
                        }`}
                      >
                        {factor.matched ? `+${factor.points}` : '0'}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{factor.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-xs text-slate-300 bg-slate-950 border border-slate-800 rounded-lg p-3">
              {finding.explanation}
            </p>
          </section>

          {/* Section C: Advisory ML Anomaly Analysis */}
          <section className="space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Cpu className="w-4 h-4 text-sky-400" />
                <span>Section C — Advisory ML Anomaly Analysis (Isolation Forest)</span>
              </div>
              <span
                className={`font-mono text-xs font-medium px-2 py-0.5 rounded border ${
                  finding.ml_is_anomaly
                    ? 'text-amber-300 border-amber-500/40 bg-amber-500/10'
                    : 'text-slate-300 border-slate-700 bg-slate-800'
                }`}
              >
                Score: {finding.ml_score.toFixed(2)} ·{' '}
                {finding.ml_is_anomaly ? 'Statistical Outlier' : 'Within Baseline'}
              </span>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-slate-400 text-[11px]">Hour of Day</div>
                  <div className="font-mono text-slate-100 mt-0.5">
                    {finding.ml_features.hour_of_day === -1
                      ? 'UNKNOWN'
                      : `${String(finding.ml_features.hour_of_day).padStart(2, '0')}:00`}
                  </div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-slate-400 text-[11px]">Path Depth</div>
                  <div className="font-mono text-slate-100 mt-0.5">
                    {finding.ml_features.path_depth}
                  </div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-slate-400 text-[11px]">Event Count</div>
                  <div className="font-mono text-slate-100 mt-0.5">
                    {finding.ml_features.source_event_count}
                  </div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-slate-400 text-[11px]">External IP</div>
                  <div className="font-mono text-slate-100 mt-0.5">
                    {finding.ml_features.is_external_ip ? 'Yes (1)' : 'No (0)'}
                  </div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-slate-400 text-[11px]">Entropy</div>
                  <div className="font-mono text-slate-100 mt-0.5">
                    {finding.ml_features.shannon_entropy.toFixed(2)}
                  </div>
                </div>
              </div>
              <p className="text-xs text-amber-200/90 bg-amber-950/30 border border-amber-500/30 rounded p-2.5">
                {finding.ml_disclaimer}
              </p>
            </div>
          </section>

          {/* Section D: Investigator Review Controls */}
          <section className="space-y-3 pb-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              <span>Section D — Investigator Review & Decision</span>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs text-slate-400 mb-1.5" htmlFor="review-status-select">
                    Review Status
                  </label>
                  <select
                    id="review-status-select"
                    value={status}
                    onChange={(e) => setStatus(e.target.value as ReviewStatus)}
                    className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
                  >
                    {REVIEW_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <div className="text-xs text-slate-400 mb-1.5">Reviewing Examiner</div>
                  <div className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-sm text-slate-300">
                    {examinerName}
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1.5" htmlFor="examiner-notes-box">
                  Examiner Notes & Verification Context
                </label>
                <textarea
                  id="examiner-notes-box"
                  rows={3}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Record verification steps, corroborating evidence references, or rationale for dismissal..."
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
                />
              </div>

              <div className="flex items-center justify-between gap-3">
                <div className="text-xs text-emerald-400">
                  {savedNotice ? 'Review decision saved and logged to chain of custody.' : ''}
                </div>
                <button
                  type="button"
                  disabled={saving}
                  onClick={handleSave}
                  className="px-4 py-2 bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-sm font-medium rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  {saving ? 'Saving...' : 'Save Review'}
                </button>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  Download,
  FileCheck2,
  FileSpreadsheet,
  FileText,
  FolderPlus,
  History,
  LayoutDashboard,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {
  ArtifactCategoryChart,
  SeverityDonutChart,
  TimelineHistogram,
} from './components/Charts.tsx';
import { FindingModal } from './components/FindingModal.tsx';
import { NewCaseModal } from './components/NewCaseModal.tsx';
import type {
  AuditEventRecord,
  CaseRecord,
  DashboardData,
  DemoFileDescriptor,
  EvidenceRecord,
  FindingRecord,
  ReportMeta,
  ReviewStatus,
  TabId,
  TestCheckResult,
  TimelineEvent,
} from './types.ts';

const TABS: Array<{ id: TabId; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'evidence', label: 'Evidence Manager', icon: FileCheck2 },
  { id: 'findings', label: 'Analysis & Findings', icon: AlertTriangle },
  { id: 'timeline', label: 'Timeline', icon: Clock },
  { id: 'reports', label: 'Report Centre', icon: FileText },
  { id: 'audit', label: 'Audit Trail', icon: History },
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('dashboard');
  const [cases, setCases] = useState<CaseRecord[]>([]);
  const [activeCaseId, setActiveCaseId] = useState<string>('');
  const [loadingCase, setLoadingCase] = useState<boolean>(true);
  const [analyzing, setAnalyzing] = useState<boolean>(false);
  const [analysisBanner, setAnalysisBanner] = useState<string>('');
  const [newCaseOpen, setNewCaseOpen] = useState<boolean>(false);

  // Case-scoped data
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [evidenceList, setEvidenceList] = useState<EvidenceRecord[]>([]);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [timelineEvents, setTimelineEvents] = useState<TimelineEvent[]>([]);
  const [timelineSources, setTimelineSources] = useState<string[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventRecord[]>([]);
  const [reportMeta, setReportMeta] = useState<ReportMeta | null>(null);
  const [demoCatalog, setDemoCatalog] = useState<DemoFileDescriptor[]>([]);

  // Evidence upload state
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [uploadSource, setUploadSource] = useState<string>('Authorized Lab Workstation Copy');
  const [uploadExaminer, setUploadExaminer] = useState<string>('Team Arun');
  const [uploading, setUploading] = useState<boolean>(false);
  const [uploadError, setUploadError] = useState<string>('');
  const [uploadSuccess, setUploadSuccess] = useState<string>('');
  const [dragActive, setDragActive] = useState<boolean>(false);
  const [copiedHashId, setCopiedHashId] = useState<string>('');

  // Findings filters & modal
  const [findingSearch, setFindingSearch] = useState<string>('');
  const [findingSeverity, setFindingSeverity] = useState<string>('All');
  const [findingType, setFindingType] = useState<string>('All');
  const [findingReviewStatus, setFindingReviewStatus] = useState<string>('All');
  const [selectedFinding, setSelectedFinding] = useState<FindingRecord | null>(null);

  // Timeline filters
  const [tlSource, setTlSource] = useState<string>('All');
  const [tlSeverity, setTlSeverity] = useState<string>('All');
  const [tlSearch, setTlSearch] = useState<string>('');

  // T1-T12 verification matrix runner state
  const [runningTests, setRunningTests] = useState<boolean>(false);
  const [testResults, setTestResults] = useState<TestCheckResult[]>([]);

  const activeCase = useMemo(
    () => cases.find((c) => c.case_id === activeCaseId) ?? null,
    [cases, activeCaseId]
  );

  const loadCasesAndDemo = useCallback(async () => {
    const [cRes, dRes] = await Promise.all([fetch('/api/cases'), fetch('/api/demo-files')]);
    const cData = (await cRes.json()) as CaseRecord[];
    const dData = (await dRes.json()) as DemoFileDescriptor[];
    setCases(cData);
    setDemoCatalog(dData);
    if (cData.length > 0) {
      setActiveCaseId((prev) => (prev && cData.some((c) => c.case_id === prev) ? prev : cData[0].case_id));
    }
  }, []);

  const loadCaseWorkspace = useCallback(async (caseId: string) => {
    if (!caseId) return;
    setLoadingCase(true);
    try {
      const [dashRes, evRes, fndRes, tlRes, audRes, repRes] = await Promise.all([
        fetch(`/api/cases/${caseId}/dashboard`),
        fetch(`/api/cases/${caseId}/evidence`),
        fetch(`/api/cases/${caseId}/findings`),
        fetch(`/api/cases/${caseId}/timeline`),
        fetch(`/api/cases/${caseId}/audit`),
        fetch(`/api/cases/${caseId}/report-meta`),
      ]);
      if (dashRes.ok) setDashboard((await dashRes.json()) as DashboardData);
      if (evRes.ok) setEvidenceList((await evRes.json()) as EvidenceRecord[]);
      if (fndRes.ok) setFindings((await fndRes.json()) as FindingRecord[]);
      if (tlRes.ok) {
        const tlJson = (await tlRes.json()) as { events: TimelineEvent[]; sources: string[] };
        setTimelineEvents(tlJson.events);
        setTimelineSources(tlJson.sources);
      }
      if (audRes.ok) setAuditEvents((await audRes.json()) as AuditEventRecord[]);
      if (repRes.ok) setReportMeta((await repRes.json()) as ReportMeta);
    } finally {
      setLoadingCase(false);
    }
  }, []);

  useEffect(() => {
    loadCasesAndDemo();
  }, [loadCasesAndDemo]);

  useEffect(() => {
    if (activeCaseId) {
      loadCaseWorkspace(activeCaseId);
    }
  }, [activeCaseId, loadCaseWorkspace]);

  const handleCreateCase = async (input: { title: string; examiner: string; notes: string }) => {
    const res = await fetch('/api/cases', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Failed to create case');
    await loadCasesAndDemo();
    setActiveCaseId(data.case_id);
    setAnalysisBanner('');
    setUploadError('');
    setUploadSuccess('');
    setActiveTab('evidence');
  };

  const handleRunAnalysis = async () => {
    if (!activeCaseId) return;
    setAnalyzing(true);
    setAnalysisBanner('');
    try {
      const res = await fetch(`/api/cases/${activeCaseId}/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ examiner: activeCase?.examiner ?? 'Team Arun' }),
      });
      const data = await res.json();
      if (!res.ok) {
        setAnalysisBanner(data.detail || 'Triage analysis failed.');
        return;
      }
      setAnalysisBanner(
        `Analysis complete (${data.rule_version}): ${data.artifact_count} artifacts parsed, ${data.finding_count} prioritized findings, all read-only vault hashes verified.`
      );
      await loadCaseWorkspace(activeCaseId);
    } finally {
      setAnalyzing(false);
    }
  };

  const uploadSingleFile = async (file: File) => {
    if (!activeCaseId) return;
    setUploading(true);
    setUploadError('');
    setUploadSuccess('');
    try {
      const form = new FormData();
      form.append('file', file);
      form.append('source', uploadSource.trim() || 'Authorized Examiner Upload');
      form.append('examiner', uploadExaminer.trim() || 'Team Arun');

      const res = await fetch(`/api/cases/${activeCaseId}/evidence`, {
        method: 'POST',
        body: form,
      });
      const data = await res.json();
      if (!res.ok) {
        setUploadError(data.detail || `Rejected "${file.name}"`);
        return;
      }
      setUploadSuccess(
        `Imported "${data.name}" (${formatBytes(data.size)}) · SHA-256 ${data.sha256.slice(0, 16)}... · ${data.integrity_status}`
      );
      await loadCaseWorkspace(activeCaseId);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setUploading(false);
    }
  };

  const handleImportDemoFile = async (filename: string) => {
    if (!activeCaseId) return;
    setUploading(true);
    setUploadError('');
    setUploadSuccess('');
    try {
      const res = await fetch(`/api/cases/${activeCaseId}/import-demo`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename }),
      });
      const data = await res.json();
      if (!res.ok) {
        setUploadError(data.detail || `Rejected demo sample "${filename}"`);
        return;
      }
      const ev = data.imported?.[0];
      setUploadSuccess(
        `Imported demo file "${ev?.name ?? filename}" · SHA-256 ${String(ev?.sha256 ?? '').slice(0, 16)}... · Verified (Read-Only)`
      );
      await loadCaseWorkspace(activeCaseId);
    } finally {
      setUploading(false);
    }
  };

  const handleSaveFindingReview = async (
    findingId: string,
    reviewStatus: ReviewStatus,
    examinerNotes: string
  ) => {
    const res = await fetch(`/api/findings/${findingId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        review_status: reviewStatus,
        examiner_notes: examinerNotes,
        examiner: activeCase?.examiner ?? 'Team Arun',
      }),
    });
    if (res.ok) {
      const updated = (await res.json()) as FindingRecord;
      setSelectedFinding(updated);
      await loadCaseWorkspace(activeCaseId);
    }
  };

  const handleCopyHash = async (evidenceId: string, hash: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedHashId(evidenceId);
      setTimeout(() => setCopiedHashId(''), 1800);
    } catch {
      // Clipboard fallback ignored
    }
  };

  const handleRunVerificationSuite = async () => {
    setRunningTests(true);
    try {
      const res = await fetch('/api/tests/run', { method: 'POST' });
      const data = (await res.json()) as { results: TestCheckResult[] };
      if (res.ok && Array.isArray(data.results)) {
        setTestResults(data.results);
      }
    } finally {
      setRunningTests(false);
    }
  };

  const artifactTypes = useMemo(
    () => Array.from(new Set(findings.map((f) => f.artifact_type))).sort(),
    [findings]
  );

  const filteredFindings = useMemo(() => {
    const q = findingSearch.trim().toLowerCase();
    return findings.filter((f) => {
      if (findingSeverity !== 'All' && f.severity !== findingSeverity) return false;
      if (findingType !== 'All' && f.artifact_type !== findingType) return false;
      if (findingReviewStatus !== 'All' && f.review_status !== findingReviewStatus) return false;
      if (q) {
        const hay = `${f.artifact_value} ${f.rule_name} ${f.source_path} ${f.explanation} ${f.raw_record}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, findingSeverity, findingType, findingReviewStatus, findingSearch]);

  const filteredTimeline = useMemo(() => {
    const q = tlSearch.trim().toLowerCase();
    return timelineEvents.filter((ev) => {
      if (tlSource !== 'All' && ev.source_path !== tlSource) return false;
      if (tlSeverity !== 'All' && ev.severity !== tlSeverity) return false;
      if (q) {
        const hay = `${ev.value} ${ev.raw_record} ${ev.source_path} ${ev.type}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [timelineEvents, tlSource, tlSeverity, tlSearch]);

  const openFindingById = (findingId: string) => {
    const match = findings.find((f) => f.finding_id === findingId);
    if (match) setSelectedFinding(match);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Bar */}
      <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur-xs sticky top-0 z-30">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 shrink-0">
            <ShieldCheck className="w-5 h-5 text-sky-400 shrink-0" />
            <span className="text-base font-semibold tracking-tight text-slate-100 whitespace-nowrap">
              Arun Cyber Triage
            </span>
          </div>

          <div className="flex items-center gap-2.5 flex-1 max-w-xl justify-center">
            <label htmlFor="active-case-select" className="sr-only">
              Active Case
            </label>
            <select
              id="active-case-select"
              value={activeCaseId}
              onChange={(e) => setActiveCaseId(e.target.value)}
              className="w-full max-w-sm bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-slate-100 focus:outline-none focus:border-sky-500 truncate"
            >
              {cases.map((c) => (
                <option key={c.case_id} value={c.case_id}>
                  {c.case_id} — {c.title}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => setNewCaseOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <FolderPlus className="w-3.5 h-3.5" />
              New Case
            </button>
          </div>

          <div className="shrink-0">
            <button
              type="button"
              disabled={!activeCaseId || analyzing}
              onClick={handleRunAnalysis}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              {analyzing ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              {analyzing ? 'Analyzing...' : 'Run Triage Analysis'}
            </button>
          </div>
        </div>

        {/* 6-Tab Navigation Strip */}
        <div className="border-t border-slate-800/80 bg-slate-950/60">
          <nav
            className="max-w-[1440px] mx-auto px-4 sm:px-6 flex items-center gap-1 overflow-x-auto"
            aria-label="Workbench sections"
          >
            {TABS.map((tab) => {
              const Icon = tab.icon;
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-2 px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'border-sky-400 text-sky-300'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{tab.label}</span>
                  {tab.id === 'findings' && findings.length > 0 && (
                    <span className="font-mono text-[11px] text-slate-400">
                      ({findings.length})
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-[1440px] w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        {/* Active Case Context Strip */}
        {activeCase && (
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-800/80 text-xs text-slate-400">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-slate-200">{activeCase.title}</span>
              <span aria-hidden="true">·</span>
              <span>Examiner: {activeCase.examiner}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">ID: {activeCase.case_id}</span>
              <span aria-hidden="true">·</span>
              <span>Status: {activeCase.status}</span>
            </div>
            <div className="font-mono text-[11px] text-slate-500">
              {dashboard?.tool_version ?? 'Arun Cyber Triage v1.0'} ·{' '}
              {dashboard?.rule_version ?? 'ACT-Rules-v1.0'}
            </div>
          </div>
        )}

        {analysisBanner && (
          <div className="bg-sky-950/40 border border-sky-500/30 rounded-lg px-4 py-3 text-xs text-sky-200 flex items-center justify-between gap-4">
            <span>{analysisBanner}</span>
            <button
              type="button"
              onClick={() => setAnalysisBanner('')}
              className="text-sky-300 hover:text-white underline shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {loadingCase && !dashboard ? (
          <div className="py-16 text-center text-sm text-slate-400">
            Loading forensic workspace...
          </div>
        ) : (
          <>
            {/* TAB 1: DASHBOARD */}
            {activeTab === 'dashboard' && dashboard && (
              <div className="space-y-6">
                {/* 4 KPI Summary Cards */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                    <div className="text-xs text-slate-400">Evidence Files</div>
                    <div className="mt-2 text-3xl font-semibold font-mono text-slate-100">
                      {dashboard.stats.evidence_count}
                    </div>
                    <div className="mt-1.5 text-xs text-slate-400">
                      Read-only vault preserved
                    </div>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                    <div className="text-xs text-slate-400">Extracted Artifacts</div>
                    <div className="mt-2 text-3xl font-semibold font-mono text-slate-100">
                      {dashboard.stats.artifact_count}
                    </div>
                    <div className="mt-1.5 text-xs text-slate-400">
                      Source file & offset linked
                    </div>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                    <div className="text-xs text-slate-400">Prioritized Alerts</div>
                    <div className="mt-2 flex items-baseline gap-3 font-mono">
                      <span className="text-3xl font-semibold text-red-400">
                        {dashboard.stats.severity_counts.High}
                      </span>
                      <span className="text-xs text-slate-400">
                        High · {dashboard.stats.severity_counts.Medium} Med ·{' '}
                        {dashboard.stats.severity_counts.Low} Low
                      </span>
                    </div>
                    <div className="mt-1.5 text-xs text-slate-400">
                      {dashboard.stats.ml_anomaly_count} ML statistical outliers
                    </div>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
                    <div className="text-xs text-slate-400">Vault Integrity Status</div>
                    <div
                      className={`mt-2 text-lg font-semibold ${
                        dashboard.stats.integrity_summary === 'Verified (Read-Only)'
                          ? 'text-emerald-400'
                          : dashboard.stats.integrity_summary === 'INTEGRITY MISMATCH'
                            ? 'text-red-400'
                            : 'text-slate-300'
                      }`}
                    >
                      {dashboard.stats.integrity_summary}
                    </div>
                    <div className="mt-1.5 text-xs text-slate-400">
                      SHA-256 pre/post-scan verified
                    </div>
                  </div>
                </div>

                {/* Charts Row */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                    <div className="flex items-center justify-between">
                      <h2 className="text-sm font-semibold text-slate-100">
                        Findings by Priority Band
                      </h2>
                      <button
                        type="button"
                        onClick={() => setActiveTab('findings')}
                        className="text-xs text-sky-400 hover:text-sky-300"
                      >
                        Inspect all findings
                      </button>
                    </div>
                    <SeverityDonutChart
                      high={dashboard.stats.severity_counts.High}
                      medium={dashboard.stats.severity_counts.Medium}
                      low={dashboard.stats.severity_counts.Low}
                    />
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                    <div className="flex items-center justify-between">
                      <h2 className="text-sm font-semibold text-slate-100">
                        Extracted Artifacts by Category
                      </h2>
                      <span className="text-xs font-mono text-slate-400">
                        {dashboard.category_counts.length} categories
                      </span>
                    </div>
                    <ArtifactCategoryChart categories={dashboard.category_counts} />
                  </div>
                </div>

                {/* Recent Chain-of-Custody Feed */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">
                      Recent Chain-of-Custody Activity
                    </h2>
                    <button
                      type="button"
                      onClick={() => setActiveTab('audit')}
                      className="text-xs text-sky-400 hover:text-sky-300"
                    >
                      View full audit log
                    </button>
                  </div>
                  {dashboard.recent_audit.length === 0 ? (
                    <div className="text-sm text-slate-500 py-4">No audit events recorded yet.</div>
                  ) : (
                    <div className="divide-y divide-slate-800">
                      {dashboard.recent_audit.map((ev) => (
                        <div
                          key={ev.event_id}
                          className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            <span className="font-mono text-sky-300 shrink-0">{ev.action}</span>
                            <span className="text-slate-300 truncate">{ev.details}</span>
                          </div>
                          <div className="font-mono text-slate-500 shrink-0">
                            {ev.user} · {ev.timestamp}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 2: EVIDENCE MANAGER */}
            {activeTab === 'evidence' && (
              <div className="space-y-6">
                {/* Upload & Validation Panel */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                  <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                    <div>
                      <h2 className="text-sm font-semibold text-slate-100">
                        Import Authorized Forensic Evidence
                      </h2>
                      <p className="text-xs text-slate-400 mt-1">
                        Supported formats: <span className="font-mono text-slate-300">.log, .txt, .csv, .json, .reg, .raw, .img, .dd</span> (max 50 MB). Originals are locked read-only (<span className="font-mono">0444</span>) and hashed with SHA-256 before parsing.
                      </p>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-xs text-slate-400 mb-1" htmlFor="ev-source-input">
                          Evidence Source Description
                        </label>
                        <input
                          id="ev-source-input"
                          type="text"
                          value={uploadSource}
                          onChange={(e) => setUploadSource(e.target.value)}
                          className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
                        />
                      </div>
                      <div>
                        <label className="block text-xs text-slate-400 mb-1" htmlFor="ev-examiner-input">
                          Importing Examiner
                        </label>
                        <input
                          id="ev-examiner-input"
                          type="text"
                          value={uploadExaminer}
                          onChange={(e) => setUploadExaminer(e.target.value)}
                          className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
                        />
                      </div>
                    </div>

                    <div
                      onDragOver={(e) => {
                        e.preventDefault();
                        setDragActive(true);
                      }}
                      onDragLeave={() => setDragActive(false)}
                      onDrop={(e) => {
                        e.preventDefault();
                        setDragActive(false);
                        const file = e.dataTransfer.files?.[0];
                        if (file) uploadSingleFile(file);
                      }}
                      className={`border border-dashed rounded-xl p-6 text-center transition-colors ${
                        dragActive
                          ? 'border-sky-400 bg-sky-950/30'
                          : 'border-slate-700 bg-slate-950/60'
                      }`}
                    >
                      <Upload className="w-6 h-6 text-slate-400 mx-auto mb-2" />
                      <p className="text-sm text-slate-200">
                        Drag and drop an evidence file here, or select from disk
                      </p>
                      <p className="text-xs text-slate-500 mt-1">
                        Unsupported executables (.exe), 0-byte files, and malformed JSON/CSV are automatically rejected.
                      </p>
                      <input
                        ref={fileInputRef}
                        type="file"
                        className="hidden"
                        onChange={(e) => {
                          const file = e.target.files?.[0];
                          if (file) uploadSingleFile(file);
                          e.target.value = '';
                        }}
                      />
                      <button
                        type="button"
                        disabled={uploading}
                        onClick={() => fileInputRef.current?.click()}
                        className="mt-4 px-4 py-2 bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-xs font-medium rounded-lg transition-colors"
                      >
                        {uploading ? 'Validating & Hashing...' : 'Select Evidence File'}
                      </button>
                    </div>

                    {uploadError && (
                      <div
                        role="alert"
                        className="bg-red-950/50 border border-red-500/40 rounded-lg p-3 text-xs text-red-200"
                      >
                        <strong className="font-semibold text-red-300">Import Rejected: </strong>
                        {uploadError}
                      </div>
                    )}

                    {uploadSuccess && (
                      <div className="bg-emerald-950/40 border border-emerald-500/40 rounded-lg p-3 text-xs text-emerald-200">
                        {uploadSuccess}
                      </div>
                    )}
                  </div>

                  {/* Quick Synthetic Demo Dataset Panel */}
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-3">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        Synthetic Demo Dataset
                      </h3>
                      <p className="text-xs text-slate-400 mt-1">
                        Import labeled synthetic files directly into the active case or test negative validation controls.
                      </p>
                    </div>
                    <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                      {demoCatalog.map((item) => (
                        <div
                          key={item.filename}
                          className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 flex items-start justify-between gap-2"
                        >
                          <div className="min-w-0">
                            <div className="font-mono text-xs text-slate-200 truncate">
                              {item.filename}
                            </div>
                            <div className="text-[11px] text-slate-400 mt-0.5 line-clamp-2">
                              {item.description}
                            </div>
                          </div>
                          <button
                            type="button"
                            disabled={uploading}
                            onClick={() => handleImportDemoFile(item.filename)}
                            className={`px-2.5 py-1 text-[11px] font-medium rounded border transition-colors whitespace-nowrap shrink-0 ${
                              item.category === 'negative_test'
                                ? 'border-amber-500/40 text-amber-300 hover:bg-amber-500/10'
                                : 'border-slate-700 text-slate-200 hover:bg-slate-800'
                            }`}
                          >
                            {item.category === 'negative_test' ? 'Test Reject' : 'Import'}
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Evidence Table */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
                  <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-100">
                      Preserved Evidence Inventory ({evidenceList.length})
                    </h3>
                    <span className="text-xs text-slate-400">
                      Stored read-only in <span className="font-mono">vault/readonly/</span>
                    </span>
                  </div>

                  {evidenceList.length === 0 ? (
                    <div className="p-8 text-center text-sm text-slate-500">
                      No evidence imported into this case yet. Upload a supported file or import from the synthetic demo dataset above.
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                          <tr>
                            <th className="py-3 px-4 font-medium">Filename</th>
                            <th className="py-3 px-4 font-medium">Type</th>
                            <th className="py-3 px-4 font-medium text-right">Size</th>
                            <th className="py-3 px-4 font-medium">Source</th>
                            <th className="py-3 px-4 font-medium">SHA-256 Cryptographic Hash</th>
                            <th className="py-3 px-4 font-medium">Imported (UTC)</th>
                            <th className="py-3 px-4 font-medium">Integrity</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800">
                          {evidenceList.map((ev) => (
                            <tr key={ev.evidence_id} className="hover:bg-slate-800/40">
                              <td className="py-3 px-4 font-mono font-medium text-slate-100">
                                {ev.name}
                              </td>
                              <td className="py-3 px-4 text-slate-300">{ev.type}</td>
                              <td className="py-3 px-4 font-mono text-right text-slate-300">
                                {formatBytes(ev.size)}
                              </td>
                              <td className="py-3 px-4 text-slate-300 max-w-xs truncate" title={ev.source}>
                                {ev.source}
                              </td>
                              <td className="py-3 px-4">
                                <div className="flex items-center gap-2">
                                  <code className="font-mono text-[11px] text-slate-300 break-all max-w-[240px] truncate" title={ev.sha256}>
                                    {ev.sha256}
                                  </code>
                                  <button
                                    type="button"
                                    onClick={() => handleCopyHash(ev.evidence_id, ev.sha256)}
                                    className="p-1 text-slate-400 hover:text-slate-100 rounded hover:bg-slate-800 shrink-0"
                                    title="Copy full SHA-256 hash"
                                  >
                                    {copiedHashId === ev.evidence_id ? (
                                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                                    ) : (
                                      <Copy className="w-3.5 h-3.5" />
                                    )}
                                  </button>
                                </div>
                              </td>
                              <td className="py-3 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                                {ev.imported_at}
                              </td>
                              <td className="py-3 px-4 whitespace-nowrap">
                                <span
                                  className={`font-medium ${
                                    ev.integrity_status === 'Verified (Read-Only)'
                                      ? 'text-emerald-400'
                                      : 'text-red-400'
                                  }`}
                                >
                                  {ev.integrity_status}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 3: ANALYSIS & FINDINGS */}
            {activeTab === 'findings' && (
              <div className="space-y-4">
                {/* Filter Bar */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
                  <div className="lg:col-span-2 relative">
                    <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={findingSearch}
                      onChange={(e) => setFindingSearch(e.target.value)}
                      placeholder="Search indicator, IP, domain, file, rule..."
                      className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
                    />
                  </div>

                  <select
                    aria-label="Filter by severity"
                    value={findingSeverity}
                    onChange={(e) => setFindingSeverity(e.target.value)}
                    className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
                  >
                    <option value="All">Severity: All</option>
                    <option value="High">High (70–100)</option>
                    <option value="Medium">Medium (40–69)</option>
                    <option value="Low">Low (0–39)</option>
                  </select>

                  <select
                    aria-label="Filter by artifact type"
                    value={findingType}
                    onChange={(e) => setFindingType(e.target.value)}
                    className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
                  >
                    <option value="All">Artifact Type: All</option>
                    {artifactTypes.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>

                  <select
                    aria-label="Filter by review status"
                    value={findingReviewStatus}
                    onChange={(e) => setFindingReviewStatus(e.target.value)}
                    className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
                  >
                    <option value="All">Review State: All</option>
                    <option value="Needs Review">Needs Review</option>
                    <option value="Confirmed">Confirmed</option>
                    <option value="Dismissed">Dismissed</option>
                    <option value="False Positive">False Positive</option>
                  </select>
                </div>

                {/* Findings Table */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
                  {filteredFindings.length === 0 ? (
                    <div className="p-10 text-center text-sm text-slate-500">
                      {findings.length === 0
                        ? 'No findings recorded yet. Import evidence and click "Run Triage Analysis".'
                        : 'No findings match the active search and filter criteria.'}
                    </div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                          <tr>
                            <th className="py-3 px-4 font-medium">Priority & Score</th>
                            <th className="py-3 px-4 font-medium">Matching Rule</th>
                            <th className="py-3 px-4 font-medium">Observed Indicator</th>
                            <th className="py-3 px-4 font-medium">Source & Offset</th>
                            <th className="py-3 px-4 font-medium text-right">Advisory ML</th>
                            <th className="py-3 px-4 font-medium">Review State</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800">
                          {filteredFindings.map((f) => {
                            const sevText =
                              f.severity === 'High'
                                ? 'text-red-400'
                                : f.severity === 'Medium'
                                  ? 'text-amber-400'
                                  : 'text-sky-400';
                            return (
                              <tr
                                key={f.finding_id}
                                onClick={() => setSelectedFinding(f)}
                                className="hover:bg-slate-800/50 cursor-pointer transition-colors"
                              >
                                <td className="py-3 px-4 font-mono whitespace-nowrap">
                                  <span className={`font-semibold ${sevText}`}>
                                    {f.severity}
                                  </span>
                                  <span className="text-slate-500"> · </span>
                                  <span className="text-slate-100">{f.score}/100</span>
                                </td>
                                <td className="py-3 px-4">
                                  <div className="font-medium text-slate-100">{f.rule_name}</div>
                                  <div className="text-[11px] font-mono text-slate-400">
                                    {f.artifact_type}
                                  </div>
                                </td>
                                <td className="py-3 px-4 font-mono text-sky-300 max-w-xs truncate" title={f.artifact_value}>
                                  {f.artifact_value}
                                </td>
                                <td className="py-3 px-4 font-mono text-slate-300 whitespace-nowrap">
                                  {f.source_path} · {f.record_offset}
                                </td>
                                <td className="py-3 px-4 font-mono text-right whitespace-nowrap">
                                  <span
                                    className={
                                      f.ml_is_anomaly ? 'text-amber-300 font-semibold' : 'text-slate-400'
                                    }
                                  >
                                    {f.ml_score.toFixed(2)}
                                    {f.ml_is_anomaly ? ' (Outlier)' : ''}
                                  </span>
                                </td>
                                <td className="py-3 px-4 whitespace-nowrap">
                                  <span
                                    className={
                                      f.review_status === 'Confirmed'
                                        ? 'text-emerald-400 font-medium'
                                        : f.review_status === 'False Positive' ||
                                            f.review_status === 'Dismissed'
                                          ? 'text-slate-400'
                                          : 'text-amber-300'
                                    }
                                  >
                                    {f.review_status}
                                  </span>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 4: TIMELINE */}
            {activeTab === 'timeline' && (
              <div className="space-y-6">
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <h2 className="text-sm font-semibold text-slate-100">
                        Event Sequence & Activity Timeline
                      </h2>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Hourly artifact distribution across imported evidence sources. Records without explicit timezones are labeled UNKNOWN_TZ.
                      </p>
                    </div>
                    <div className="flex items-center gap-4 text-[11px] text-slate-400">
                      <span className="flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 bg-red-500 rounded-xs inline-block" /> High
                      </span>
                      <span className="flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 bg-amber-500 rounded-xs inline-block" /> Medium
                      </span>
                      <span className="flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 bg-sky-500 rounded-xs inline-block" /> Low
                      </span>
                      <span className="flex items-center gap-1.5">
                        <span className="w-2.5 h-2.5 bg-slate-600 rounded-xs inline-block" /> Info
                      </span>
                    </div>
                  </div>
                  <TimelineHistogram events={filteredTimeline} />
                </div>

                {/* Timeline Filters */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="relative">
                    <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={tlSearch}
                      onChange={(e) => setTlSearch(e.target.value)}
                      placeholder="Filter timeline events..."
                      className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
                    />
                  </div>
                  <select
                    aria-label="Filter timeline by source file"
                    value={tlSource}
                    onChange={(e) => setTlSource(e.target.value)}
                    className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
                  >
                    <option value="All">Source File: All</option>
                    {timelineSources.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label="Filter timeline by severity"
                    value={tlSeverity}
                    onChange={(e) => setTlSeverity(e.target.value)}
                    className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
                  >
                    <option value="All">Severity: All</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                    <option value="Info">Info (Unflagged)</option>
                  </select>
                </div>

                {/* Chronological Stream Table */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
                  {filteredTimeline.length === 0 ? (
                    <div className="p-8 text-center text-sm text-slate-500">
                      No timeline events match the selected filters.
                    </div>
                  ) : (
                    <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 sticky top-0">
                          <tr>
                            <th className="py-3 px-4 font-medium">Timestamp</th>
                            <th className="py-3 px-4 font-medium">Source & Offset</th>
                            <th className="py-3 px-4 font-medium">Type</th>
                            <th className="py-3 px-4 font-medium">Observed Event / Indicator</th>
                            <th className="py-3 px-4 font-medium">Triage Status</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800">
                          {filteredTimeline.map((ev) => (
                            <tr
                              key={ev.artifact_id}
                              onClick={() => {
                                if (ev.finding_id) openFindingById(ev.finding_id);
                              }}
                              className={`hover:bg-slate-800/40 ${
                                ev.finding_id ? 'cursor-pointer' : ''
                              }`}
                            >
                              <td className="py-2.5 px-4 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                                {ev.event_time}
                              </td>
                              <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                                {ev.source_path} · {ev.record_offset}
                              </td>
                              <td className="py-2.5 px-4 font-mono text-slate-300 whitespace-nowrap">
                                {ev.type}
                              </td>
                              <td className="py-2.5 px-4 font-mono text-slate-200 max-w-md truncate" title={ev.raw_record}>
                                {ev.value}
                              </td>
                              <td className="py-2.5 px-4 whitespace-nowrap font-mono">
                                {ev.finding_id ? (
                                  <span
                                    className={
                                      ev.severity === 'High'
                                        ? 'text-red-400 font-semibold'
                                        : ev.severity === 'Medium'
                                          ? 'text-amber-400 font-semibold'
                                          : 'text-sky-400'
                                    }
                                  >
                                    {ev.severity} ({ev.score})
                                  </span>
                                ) : (
                                  <span className="text-slate-500">Observed</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 5: REPORT CENTRE */}
            {activeTab === 'reports' && activeCase && (
              <div className="space-y-6">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col justify-between space-y-4">
                    <div className="space-y-2">
                      <FileText className="w-6 h-6 text-red-400" />
                      <h3 className="text-base font-semibold text-slate-100">
                        PDF Investigation Report
                      </h3>
                      <p className="text-xs text-slate-400 leading-relaxed">
                        Formatted forensic report with case overview, SHA-256 inventory, mandatory hash authenticity disclaimer, prioritized findings, timeline snapshot, and tool limitations.
                      </p>
                    </div>
                    <a
                      href={`/api/cases/${activeCase.case_id}/export/pdf`}
                      download
                      className="inline-flex items-center justify-center gap-2 px-4 py-2.5 bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold rounded-lg transition-colors"
                    >
                      <Download className="w-4 h-4" />
                      Download PDF Report
                    </a>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col justify-between space-y-4">
                    <div className="space-y-2">
                      <FileCheck2 className="w-6 h-6 text-sky-400" />
                      <h3 className="text-base font-semibold text-slate-100">
                        Structured JSON Export
                      </h3>
                      <p className="text-xs text-slate-400 leading-relaxed">
                        Machine-readable investigation archive containing case metadata, evidence hashes, observed facts, score breakdowns, advisory ML features, timeline, and audit trail.
                      </p>
                    </div>
                    <a
                      href={`/api/cases/${activeCase.case_id}/export/json`}
                      download
                      className="inline-flex items-center justify-center gap-2 px-4 py-2.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-semibold rounded-lg transition-colors"
                    >
                      <Download className="w-4 h-4" />
                      Download JSON Archive
                    </a>
                  </div>

                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col justify-between space-y-4">
                    <div className="space-y-2">
                      <FileSpreadsheet className="w-6 h-6 text-emerald-400" />
                      <h3 className="text-base font-semibold text-slate-100">
                        Flat CSV Findings Table
                      </h3>
                      <p className="text-xs text-slate-400 leading-relaxed">
                        Spreadsheet-ready flat table of all findings with source file, line/byte offset, SHA-256 reference, score explanation, ML score, and examiner review notes.
                      </p>
                    </div>
                    <a
                      href={`/api/cases/${activeCase.case_id}/export/csv`}
                      download
                      className="inline-flex items-center justify-center gap-2 px-4 py-2.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-semibold rounded-lg transition-colors"
                    >
                      <Download className="w-4 h-4" />
                      Download CSV Table
                    </a>
                  </div>
                </div>

                {reportMeta && (
                  <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                    <h3 className="text-sm font-semibold text-slate-100">
                      Included Report Scope, Hash Disclaimer & Known Limitations
                    </h3>
                    <div className="bg-amber-950/30 border border-amber-500/30 rounded-lg p-4 text-xs text-amber-200 space-y-1.5">
                      <div className="font-semibold text-amber-300">
                        Mandatory Forensic Authenticity Notice
                      </div>
                      <p>{reportMeta.disclaimer}</p>
                      <p>{reportMeta.ml_disclaimer}</p>
                    </div>
                    <div className="text-xs text-slate-300 space-y-2">
                      <div>
                        <span className="font-semibold text-slate-100">Analysis Scope: </span>
                        {reportMeta.analysis_scope}
                      </div>
                      <div>
                        <div className="font-semibold text-slate-100 mb-1">
                          Documented Limitations:
                        </div>
                        <ul className="list-disc pl-5 space-y-1 text-slate-400">
                          {reportMeta.limitations.map((lim) => (
                            <li key={lim}>{lim}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* TAB 6: AUDIT TRAIL & T1-T12 VERIFICATION */}
            {activeTab === 'audit' && (
              <div className="space-y-6">
                <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
                  <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-100">
                      Immutable Chain-of-Custody Audit Log ({auditEvents.length} events)
                    </h2>
                    <span className="text-xs text-slate-400">
                      Every import, hash check, scan, review, and export is timestamped
                    </span>
                  </div>
                  {auditEvents.length === 0 ? (
                    <div className="p-8 text-center text-sm text-slate-500">
                      No audit events recorded for this case.
                    </div>
                  ) : (
                    <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 sticky top-0">
                          <tr>
                            <th className="py-3 px-4 font-medium">Timestamp (UTC)</th>
                            <th className="py-3 px-4 font-medium">Examiner</th>
                            <th className="py-3 px-4 font-medium">Action</th>
                            <th className="py-3 px-4 font-medium">Details</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800">
                          {auditEvents.map((ev) => (
                            <tr key={ev.event_id} className="hover:bg-slate-800/40">
                              <td className="py-2.5 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                                {ev.timestamp}
                              </td>
                              <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">
                                {ev.user}
                              </td>
                              <td className="py-2.5 px-4 font-mono text-sky-300 whitespace-nowrap">
                                {ev.action}
                              </td>
                              <td className="py-2.5 px-4 text-slate-300">{ev.details}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {/* Automated T1-T12 Acceptance Matrix Runner */}
                <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-4">
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">
                        Automated Acceptance Matrix Verification (T1–T12)
                      </h3>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Executes all 12 forensic integrity, parser, scoring, timeline, report export, and source preservation tests in an isolated sandbox.
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={runningTests}
                      onClick={handleRunVerificationSuite}
                      className="inline-flex items-center gap-2 px-4 py-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 disabled:opacity-50 text-slate-100 text-xs font-semibold rounded-lg transition-colors"
                    >
                      {runningTests ? (
                        <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Play className="w-3.5 h-3.5 text-emerald-400" />
                      )}
                      {runningTests ? 'Running T1–T12...' : 'Run T1–T12 Test Suite'}
                    </button>
                  </div>

                  {testResults.length > 0 && (
                    <div className="border border-slate-800 rounded-lg overflow-hidden">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                          <tr>
                            <th className="py-2.5 px-3 font-medium">Test</th>
                            <th className="py-2.5 px-3 font-medium">Check</th>
                            <th className="py-2.5 px-3 font-medium">Result</th>
                            <th className="py-2.5 px-3 font-medium">Observed Output</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800">
                          {testResults.map((t) => (
                            <tr key={t.test_id} className="hover:bg-slate-800/30">
                              <td className="py-2.5 px-3 font-mono text-slate-200">{t.test_id}</td>
                              <td className="py-2.5 px-3 font-medium text-slate-200">{t.name}</td>
                              <td className="py-2.5 px-3 font-mono">
                                <span className={t.passed ? 'text-emerald-400' : 'text-red-400'}>
                                  {t.passed ? 'PASS' : 'FAIL'} ({t.duration_ms}ms)
                                </span>
                              </td>
                              <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300">
                                {t.observed}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </main>

      {/* Modals */}
      <FindingModal
        finding={selectedFinding}
        examinerName={activeCase?.examiner ?? 'Team Arun'}
        onClose={() => setSelectedFinding(null)}
        onSaveReview={handleSaveFindingReview}
      />

      <NewCaseModal
        open={newCaseOpen}
        onClose={() => setNewCaseOpen(false)}
        onCreate={handleCreateCase}
      />
    </div>
  );
}

import React from 'react';
import type { TimelineEvent } from '../types.ts';

interface SeverityDonutProps {
  high: number;
  medium: number;
  low: number;
}

export function SeverityDonutChart({ high, medium, low }: SeverityDonutProps) {
  const total = high + medium + low;
  const radius = 56;
  const circumference = 2 * Math.PI * radius;

  const segments = [
    { label: 'High (70–100)', count: high, color: '#ef4444', textClass: 'text-red-400' },
    { label: 'Medium (40–69)', count: medium, color: '#f59e0b', textClass: 'text-amber-400' },
    { label: 'Low (0–39)', count: low, color: '#38bdf8', textClass: 'text-sky-400' },
  ];

  let offset = 0;

  return (
    <div className="flex flex-col sm:flex-row items-center gap-8">
      <div className="relative w-40 h-40 shrink-0 flex items-center justify-center">
        <svg viewBox="0 0 144 144" className="w-full h-full -rotate-90">
          <circle
            cx="72"
            cy="72"
            r={radius}
            fill="none"
            stroke="#1e293b"
            strokeWidth="16"
          />
          {total > 0 &&
            segments.map((seg) => {
              if (seg.count === 0) return null;
              const segLen = (seg.count / total) * circumference;
              const dashArray = `${segLen} ${circumference - segLen}`;
              const dashOffset = -offset;
              offset += segLen;
              return (
                <circle
                  key={seg.label}
                  cx="72"
                  cy="72"
                  r={radius}
                  fill="none"
                  stroke={seg.color}
                  strokeWidth="16"
                  strokeDasharray={dashArray}
                  strokeDashoffset={dashOffset}
                  strokeLinecap="butt"
                />
              );
            })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-2xl font-semibold font-mono text-slate-100">{total}</span>
          <span className="text-xs text-slate-400">Findings</span>
        </div>
      </div>

      <div className="flex-1 w-full space-y-3">
        {segments.map((seg) => {
          const pct = total > 0 ? Math.round((seg.count / total) * 100) : 0;
          return (
            <div key={seg.label} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-2 text-slate-300">
                  <span
                    className="inline-block w-2.5 h-2.5 rounded-sm"
                    style={{ backgroundColor: seg.color }}
                  />
                  {seg.label}
                </span>
                <span className={`font-mono font-medium ${seg.textClass}`}>
                  {seg.count} ({pct}%)
                </span>
              </div>
              <div className="h-1.5 w-full bg-slate-800 rounded-sm overflow-hidden">
                <div
                  className="h-full transition-all duration-300"
                  style={{ width: `${pct}%`, backgroundColor: seg.color }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

interface CategoryBarProps {
  categories: Array<{ category: string; count: number }>;
}

export function ArtifactCategoryChart({ categories }: CategoryBarProps) {
  if (categories.length === 0) {
    return (
      <div className="h-40 flex items-center justify-center text-sm text-slate-500">
        No artifacts extracted yet. Run Triage Analysis to populate categories.
      </div>
    );
  }

  const maxCount = Math.max(...categories.map((c) => c.count), 1);

  return (
    <div className="space-y-2.5">
      {categories.slice(0, 7).map((item) => {
        const pct = Math.max(4, Math.round((item.count / maxCount) * 100));
        return (
          <div key={item.category} className="grid grid-cols-[150px_1fr_48px] items-center gap-3 text-xs">
            <span className="font-mono text-slate-300 truncate" title={item.category}>
              {item.category}
            </span>
            <div className="h-2.5 bg-slate-800 rounded-sm overflow-hidden">
              <div
                className="h-full bg-sky-500 transition-all duration-300"
                style={{ width: `${pct}%` }}
              />
            </div>
            <span className="font-mono text-right text-slate-200">{item.count}</span>
          </div>
        );
      })}
    </div>
  );
}

interface TimelineHistogramProps {
  events: TimelineEvent[];
}

export function TimelineHistogram({ events }: TimelineHistogramProps) {
  const dated = events.filter((e) => e.event_time && e.event_time !== 'UNKNOWN_TZ');
  if (dated.length === 0) {
    return (
      <div className="h-28 flex items-center justify-center text-xs text-slate-500">
        No timestamped events match the current timeline filters.
      </div>
    );
  }

  // Group by YYYY-MM-DD HH:00
  const bucketMap = new Map<
    string,
    { label: string; high: number; medium: number; low: number; info: number }
  >();

  for (const ev of dated) {
    const bucketKey = ev.event_time.slice(0, 13); // YYYY-MM-DDTHH
    const label = `${ev.event_time.slice(11, 13)}:00`;
    if (!bucketMap.has(bucketKey)) {
      bucketMap.set(bucketKey, { label, high: 0, medium: 0, low: 0, info: 0 });
    }
    const b = bucketMap.get(bucketKey)!;
    if (ev.severity === 'High') b.high++;
    else if (ev.severity === 'Medium') b.medium++;
    else if (ev.severity === 'Low') b.low++;
    else b.info++;
  }

  const buckets = Array.from(bucketMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([, val]) => val);

  const maxTotal = Math.max(
    ...buckets.map((b) => b.high + b.medium + b.low + b.info),
    1
  );

  return (
    <div className="space-y-3">
      <div className="flex items-end gap-2 h-32 pt-2 border-b border-slate-800">
        {buckets.map((b, idx) => {
          const total = b.high + b.medium + b.low + b.info;
          const heightPct = Math.max(8, Math.round((total / maxTotal) * 100));
          const hPct = total > 0 ? (b.high / total) * 100 : 0;
          const mPct = total > 0 ? (b.medium / total) * 100 : 0;
          const lPct = total > 0 ? (b.low / total) * 100 : 0;
          const iPct = Math.max(0, 100 - hPct - mPct - lPct);

          return (
            <div
              key={`${b.label}-${idx}`}
              className="flex-1 min-w-[28px] h-full flex flex-col justify-end items-center group"
              title={`${b.label} UTC — Total: ${total} (High: ${b.high}, Med: ${b.medium}, Low: ${b.low}, Info: ${b.info})`}
            >
              <span className="text-[11px] font-mono text-slate-400 mb-1 opacity-80 group-hover:text-slate-100">
                {total}
              </span>
              <div
                className="w-full max-w-[40px] rounded-t-sm overflow-hidden flex flex-col justify-end bg-slate-800"
                style={{ height: `${heightPct}%` }}
              >
                {b.high > 0 && <div style={{ height: `${hPct}%` }} className="bg-red-500 w-full" />}
                {b.medium > 0 && <div style={{ height: `${mPct}%` }} className="bg-amber-500 w-full" />}
                {b.low > 0 && <div style={{ height: `${lPct}%` }} className="bg-sky-500 w-full" />}
                {b.info > 0 && <div style={{ height: `${iPct}%` }} className="bg-slate-600 w-full" />}
              </div>
            </div>
          );
        })}
      </div>
      <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
        {buckets.map((b, idx) => (
          <span key={`${b.label}-lbl-${idx}`} className="flex-1 text-center truncate">
            {b.label}
          </span>
        ))}
      </div>
    </div>
  );
}

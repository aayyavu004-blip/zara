import React, { useState } from 'react';
import { X } from 'lucide-react';

interface NewCaseModalProps {
  open: boolean;
  onClose: () => void;
  onCreate: (input: { title: string; examiner: string; notes: string }) => Promise<void>;
}

export function NewCaseModal({ open, onClose, onCreate }: NewCaseModalProps) {
  const [title, setTitle] = useState('');
  const [examiner, setExaminer] = useState('Team Arun');
  const [notes, setNotes] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) {
      setError('Please enter a case title.');
      return;
    }
    setError('');
    setSubmitting(true);
    try {
      await onCreate({
        title: title.trim(),
        examiner: examiner.trim() || 'Team Arun',
        notes: notes.trim(),
      });
      setTitle('');
      setNotes('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create case');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-case-title"
    >
      <div className="w-full max-w-lg bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 id="new-case-title" className="text-base font-semibold text-slate-100">
            Create New Investigation Case
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {error && (
            <div className="text-xs text-red-300 bg-red-950/50 border border-red-500/40 rounded-lg p-3">
              {error}
            </div>
          )}

          <div>
            <label className="block text-xs text-slate-400 mb-1.5" htmlFor="case-title-input">
              Case Title
            </label>
            <input
              id="case-title-input"
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Endpoint WS-12 Lateral Movement Triage"
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
              autoFocus
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5" htmlFor="case-examiner-input">
              Lead Examiner / Team
            </label>
            <input
              id="case-examiner-input"
              type="text"
              value={examiner}
              onChange={(e) => setExaminer(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-sky-500"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5" htmlFor="case-notes-input">
              Initial Case Notes
            </label>
            <textarea
              id="case-notes-input"
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Scope, authorized evidence source, incident ticket reference..."
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-sm text-slate-300 hover:text-slate-100 hover:bg-slate-800 rounded-lg transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-sm font-medium rounded-lg transition-colors"
            >
              {submitting ? 'Creating...' : 'Create Case'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

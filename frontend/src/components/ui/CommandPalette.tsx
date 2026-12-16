import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  BarChart3,
  BriefcaseBusiness,
  Clock3,
  Database,
  FileText,
  LayoutDashboard,
  Radio,
  Search,
  Settings,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import type { Investigation } from '../../types';

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  investigations: Investigation[];
  onSelectCase: (id: string) => void;
}

const commands = [
  { label: 'Overview', hint: 'Workspace pulse', to: '/', icon: LayoutDashboard, group: 'Navigate' },
  { label: 'Cases', hint: 'Investigation registry', to: '/investigations', icon: BriefcaseBusiness, group: 'Navigate' },
  { label: 'Evidence', hint: 'Artifact repository', to: '/evidence', icon: Database, group: 'Navigate' },
  { label: 'Evidence intake', hint: 'Upload and seal logs', to: '/ingestion', icon: Upload, group: 'Navigate' },
  { label: 'Timeline', hint: 'Correlated event stream', to: '/timeline', icon: Clock3, group: 'Navigate' },
  { label: 'Detections', hint: 'Correlation findings', to: '/analysis', icon: AlertTriangle, group: 'Navigate' },
  { label: 'Live sources', hint: 'Tail and replay feeds', to: '/live', icon: Radio, group: 'Navigate' },
  { label: 'Integrity', hint: 'Custody and tamper checks', to: '/integrity', icon: ShieldCheck, group: 'Navigate' },
  { label: 'Reports', hint: 'Generate case packages', to: '/reports', icon: FileText, group: 'Navigate' },
  { label: 'Triage benchmark', hint: 'Measure analyst effort', to: '/triage', icon: BarChart3, group: 'Navigate' },
  { label: 'Detection rules', hint: 'Inspect alert parameters', to: '/alert-parameters', icon: ShieldCheck, group: 'Navigate' },
  { label: 'Settings', hint: 'Endpoint and diagnostics', to: '/settings', icon: Settings, group: 'Navigate' },
];

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  isOpen,
  onClose,
  investigations,
  onSelectCase,
}) => {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!isOpen) return;
    setQuery('');
    setSelected(0);
    const timer = window.setTimeout(() => inputRef.current?.focus(), 30);
    return () => window.clearTimeout(timer);
  }, [isOpen]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    const nav = commands.filter((command) =>
      !q || `${command.label} ${command.hint}`.toLowerCase().includes(q)
    );
    const cases = investigations
      .filter((investigation) =>
        !q || `${investigation.name} ${investigation.category}`.toLowerCase().includes(q)
      )
      .slice(0, 6)
      .map((investigation) => ({
        label: investigation.name,
        hint: `${investigation.category} · ${investigation.status.toLowerCase()}`,
        icon: BriefcaseBusiness,
        group: 'Switch case',
        caseId: investigation.id,
      }));
    return [...nav, ...cases];
  }, [investigations, query]);

  useEffect(() => {
    if (selected >= results.length) setSelected(Math.max(0, results.length - 1));
  }, [results.length, selected]);

  const run = (index: number) => {
    const result = results[index];
    if (!result) return;
    if ('to' in result && result.to) navigate(result.to);
    if ('caseId' in result && result.caseId) onSelectCase(result.caseId);
    onClose();
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-[90] flex items-start justify-center p-4 pt-[12vh] sm:pt-[16vh]">
      <div className="fixed inset-0 bg-black/70 backdrop-blur-sm" onClick={onClose} aria-hidden="true" />
      <div className="animate-scale-in relative z-10 w-full max-w-xl overflow-hidden rounded-xl border border-vig-border bg-vig-surface shadow-[0_40px_140px_-40px_rgba(0,0,0,0.95)]">
        <div className="flex items-center gap-3 border-b border-vig-border px-4">
          <Search className="h-4 w-4 shrink-0 text-vig-text-muted" />
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setSelected(0);
            }}
            onKeyDown={(event) => {
              if (event.key === 'ArrowDown') {
                event.preventDefault();
                setSelected((current) => Math.min(results.length - 1, current + 1));
              }
              if (event.key === 'ArrowUp') {
                event.preventDefault();
                setSelected((current) => Math.max(0, current - 1));
              }
              if (event.key === 'Enter') {
                event.preventDefault();
                run(selected);
              }
              if (event.key === 'Escape') onClose();
            }}
            placeholder="Jump to a page or switch case…"
            className="h-12 min-w-0 flex-1 bg-transparent text-sm text-vig-text-primary outline-none placeholder:text-vig-text-muted"
          />
          <kbd className="rounded border border-vig-border bg-vig-bg px-1.5 py-0.5 font-mono text-[9px] text-vig-text-muted">ESC</kbd>
        </div>
        <div className="max-h-[52vh] overflow-y-auto p-2">
          {results.length === 0 && (
            <div className="px-3 py-10 text-center text-xs text-vig-text-muted">No matching command or case.</div>
          )}
          {results.map((result, index) => {
            const Icon = result.icon;
            const active = index === selected;
            return (
              <button
                key={`${result.group}-${result.label}-${index}`}
                type="button"
                onMouseEnter={() => setSelected(index)}
                onClick={() => run(index)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left transition-colors ${
                  active ? 'bg-vig-raised' : 'hover:bg-vig-surface-alt'
                }`}
              >
                <span className={`grid h-7 w-7 shrink-0 place-items-center rounded-lg ${active ? 'bg-vig-accent/12 text-vig-accent' : 'bg-vig-surface-alt text-vig-text-muted'}`}>
                  <Icon className="h-3.5 w-3.5" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-xs font-medium text-vig-text-primary">{result.label}</span>
                  <span className="block truncate text-[10px] text-vig-text-muted">{result.hint}</span>
                </span>
                <span className="font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">{result.group}</span>
                {active && <ArrowRight className="h-3.5 w-3.5 text-vig-text-muted" />}
              </button>
            );
          })}
        </div>
        <div className="flex items-center justify-between border-t border-vig-border bg-vig-bg/40 px-4 py-2 text-[10px] text-vig-text-muted">
          <span>Navigate with ↑↓ · open with ↵</span>
          <span className="font-mono">VIGILANCE / COMMAND</span>
        </div>
      </div>
    </div>
  );
};

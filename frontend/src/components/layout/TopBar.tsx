import React from 'react';
import { useLocation } from 'react-router-dom';
import { useInvestigations } from '../../hooks/useInvestigations';

interface TopBarProps {
  collapsed: boolean;
}

const sectionTitles: Record<string, string> = {
  '/': 'Overview',
  '/investigations': 'Investigations',
  '/evidence': 'Evidence',
  '/ingestion': 'Log Ingestion',
  '/live': 'Live Feed',
  '/timeline': 'Timeline',
  '/integrity': 'Integrity',
  '/analysis': 'Analysis',
  '/assistant': 'AI Assistant',
  '/reports': 'Reports',
  '/triage': 'Triage',
};

export const TopBar: React.FC<TopBarProps> = ({ collapsed }) => {
  const { investigations, activeInvestigationId, selectActiveInvestigation, loading } = useInvestigations();
  const location = useLocation();
  const sectionTitle =
    sectionTitles[location.pathname] ||
    (location.pathname.startsWith('/investigations/') ? 'Case Detail' : 'Workspace');

  const selectedInvestigationId =
    investigations.some((inv) => inv.id === activeInvestigationId)
      ? activeInvestigationId
      : investigations[0]?.id || '';

  return (
    <header
      className={`fixed top-0 right-0 h-16 bg-[#0d1117]/90 backdrop-blur-md border-b border-[#1e293b] z-20 flex items-center justify-between px-6 transition-all duration-200 ${
        collapsed ? 'left-16' : 'left-60'
      }`}
    >
      <div className="flex items-center gap-3">
        <span className="font-mono text-xs tracking-widest text-slate-500 hidden sm:inline">
          WORKSPACE
        </span>
        <span className="text-slate-600 hidden sm:inline">/</span>
        <span className="text-sm font-semibold text-sky-300">
          {sectionTitle}
        </span>
      </div>

      <div className="flex items-center gap-2 max-w-md w-full justify-center px-4">
        <div className="flex items-center gap-2 w-full max-w-xs">
          <label htmlFor="topbar-investigation-select" className="text-xs font-mono text-slate-400 shrink-0 hidden md:inline">
            ACTIVE CASE:
          </label>
          <select
            id="topbar-investigation-select"
            value={selectedInvestigationId}
            onChange={(e) => selectActiveInvestigation(e.target.value)}
            disabled={loading || investigations.length === 0}
            className="w-full bg-[#111827] border border-[#1e293b] text-slate-200 text-xs rounded-md px-2.5 py-1.5 focus:outline-none focus:border-sky-500 font-mono transition-colors cursor-pointer truncate"
          >
            {investigations.length === 0 ? (
              <option value="">{loading ? 'Loading cases...' : 'No Active Investigations'}</option>
            ) : (
              investigations.map((inv) => (
                <option key={inv.id} value={inv.id}>
                  [{inv.category.toUpperCase()}] {inv.name}
                </option>
              ))
            )}
          </select>
        </div>
      </div>

      <div className="hidden lg:flex items-center text-[11px] font-mono uppercase tracking-wider text-slate-500">
        ML DETECTION ACTIVE
      </div>
    </header>
  );
};

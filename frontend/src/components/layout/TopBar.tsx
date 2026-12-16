import React, { useCallback, useEffect, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { LogOut, Menu, Search, UserRound } from 'lucide-react';
import { useAuth } from '../../contexts/AuthContext';
import { CaseSelector } from '../ui/CaseSelector';
import { systemApi, aiApi } from '../../services/api';
import type { Investigation } from '../../types';

interface TopBarProps {
  collapsed: boolean;
  onOpenMenu: () => void;
  onOpenCommand: () => void;
  investigations: Investigation[];
  activeInvestigationId: string;
  onSelectInvestigation: (id: string) => void;
  loading: boolean;
}

const sectionTitles: Record<string, { label: string; group: string }> = {
  '/': { label: 'Overview', group: 'Workspace' },
  '/investigations': { label: 'Cases', group: 'Workspace' },
  '/evidence': { label: 'Evidence', group: 'Workspace' },
  '/ingestion': { label: 'Intake', group: 'Workspace' },
  '/live': { label: 'Live sources', group: 'Investigate' },
  '/timeline': { label: 'Timeline', group: 'Investigate' },
  '/integrity': { label: 'Integrity', group: 'Assurance' },
  '/analysis': { label: 'Detections', group: 'Investigate' },
  '/alert-parameters': { label: 'Detection rules', group: 'Configure' },
  '/reports': { label: 'Reports', group: 'Assurance' },
  '/triage': { label: 'Triage', group: 'Assurance' },
  '/settings': { label: 'Settings', group: 'Configure' },
};

export const TopBar: React.FC<TopBarProps> = ({
  collapsed,
  onOpenMenu,
  onOpenCommand,
  investigations,
  activeInvestigationId,
  onSelectInvestigation,
  loading,
}) => {
  const { enabled, user, logout } = useAuth();
  const location = useLocation();
  const [serviceState, setServiceState] = useState<'checking' | 'online' | 'degraded' | 'offline'>('checking');

  const checkServices = useCallback(async () => {
    setServiceState('checking');
    try {
      await systemApi.checkHealth();
    } catch {
      setServiceState('offline');
      return;
    }
    try {
      const response = await aiApi.status();
      setServiceState(response.data?.ready ? 'online' : 'degraded');
    } catch {
      setServiceState('degraded');
    }
  }, []);

  useEffect(() => {
    checkServices();
    const timer = window.setInterval(checkServices, 60_000);
    return () => window.clearInterval(timer);
  }, [checkServices]);

  const selectedInvestigationId =
    investigations.some((investigation) => investigation.id === activeInvestigationId)
      ? activeInvestigationId
      : investigations[0]?.id || '';

  const section =
    sectionTitles[location.pathname] ||
    (location.pathname.startsWith('/investigations/')
      ? { label: 'Case detail', group: 'Workspace' }
      : { label: 'Workspace', group: 'VIGILANCE' });

  const serviceCopy = {
    checking: 'Checking',
    online: 'Detection online',
    degraded: 'Detection degraded',
    offline: 'Backend offline',
  }[serviceState];

  const serviceTone = {
    checking: 'bg-vig-warning',
    online: 'bg-vig-success',
    degraded: 'bg-vig-warning',
    offline: 'bg-vig-danger',
  }[serviceState];

  const initials = (user?.name || 'Local workspace')
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0])
    .join('')
    .toUpperCase();

  return (
    <header
      className={`fixed inset-x-0 top-0 z-20 flex h-16 items-center gap-3 border-b border-vig-border bg-vig-bg/80 px-3 backdrop-blur-xl sm:px-5 ${
        collapsed ? 'lg:left-[76px]' : 'lg:left-[260px]'
      }`}
    >
      <div className="flex min-w-0 items-center gap-2.5">
        <button
          onClick={onOpenMenu}
          className="grid h-9 w-9 place-items-center rounded-lg border border-vig-border text-vig-text-secondary hover:bg-vig-surface-alt hover:text-vig-text-primary lg:hidden"
          aria-label="Open navigation"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="hidden min-w-0 items-center gap-2 sm:flex">
          <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-vig-text-muted">{section.group}</span>
          <span className="text-vig-border-strong">/</span>
          <span className="truncate text-xs font-medium text-vig-text-primary">{section.label}</span>
        </div>
        <span className="truncate text-xs font-medium text-vig-text-primary sm:hidden">{section.label}</span>
      </div>

      <button
        type="button"
        onClick={onOpenCommand}
        className="group ml-auto flex h-9 min-w-0 items-center gap-2 rounded-lg border border-vig-border bg-vig-surface/60 px-2.5 text-left text-vig-text-muted transition-colors hover:border-vig-border-strong hover:bg-vig-surface-alt hover:text-vig-text-secondary lg:ml-6 lg:w-[270px]"
      >
        <Search className="h-3.5 w-3.5 shrink-0" />
        <span className="hidden flex-1 truncate text-[11px] lg:block">Jump to page or case…</span>
        <kbd className="hidden rounded border border-vig-border bg-vig-bg px-1.5 py-0.5 font-mono text-[9px] text-vig-text-muted lg:block">
          ⌘K
        </kbd>
      </button>

      <div className="hidden min-w-[180px] max-w-[260px] flex-1 lg:block xl:flex-none xl:w-[210px]">
        <CaseSelector
          investigations={investigations}
          value={selectedInvestigationId}
          onChange={onSelectInvestigation}
          loading={loading}
        />
      </div>

      <button
        type="button"
        onClick={checkServices}
        className="hidden shrink-0 items-center gap-2 text-[10px] text-vig-text-muted transition-colors hover:text-vig-text-secondary 2xl:flex"
        title="Re-check backend and detection engine status"
      >
        <span className={`${serviceState === 'checking' ? 'pulse-dot' : ''} h-1.5 w-1.5 rounded-full ${serviceTone}`} />
        {serviceCopy}
      </button>

      <div className="ml-auto flex shrink-0 items-center gap-2 border-l border-vig-border pl-2 sm:pl-3">
        <div className="w-[104px] min-w-0 sm:w-[140px] lg:hidden">
          <CaseSelector
            investigations={investigations}
            value={selectedInvestigationId}
            onChange={onSelectInvestigation}
            loading={loading}
          />
        </div>
        <div className="hidden text-right md:block">
          <div className="max-w-[140px] truncate text-[11px] font-medium text-vig-text-primary">
            {user?.name || 'Local workspace'}
          </div>
          <div className="font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">
            {user?.role || 'No sign-in'}
          </div>
        </div>
        <div className="grid h-8 w-8 place-items-center rounded-full border border-vig-border bg-vig-surface-alt text-[10px] font-semibold text-vig-accent" title={user?.email || 'Local workspace'}>
          {initials || <UserRound className="h-3.5 w-3.5" />}
        </div>
        {enabled && (
          <button
            onClick={() => logout()}
            className="grid h-8 w-8 place-items-center rounded-lg text-vig-text-muted hover:bg-vig-surface-alt hover:text-vig-text-primary"
            title="Sign out"
            aria-label="Sign out"
          >
            <LogOut className="h-4 w-4" />
          </button>
        )}
      </div>
    </header>
  );
};

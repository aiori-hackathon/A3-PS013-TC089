import React from 'react';
import { BriefcaseBusiness } from 'lucide-react';
import type { Investigation } from '../../types';

interface CaseSelectorProps {
  investigations: Investigation[];
  value: string;
  onChange: (id: string) => void;
  loading?: boolean;
  label?: string;
  includeAll?: boolean;
  allLabel?: string;
  className?: string;
  disabled?: boolean;
}

export const CaseSelector: React.FC<CaseSelectorProps> = ({
  investigations,
  value,
  onChange,
  loading = false,
  label,
  includeAll = false,
  allLabel = 'All cases',
  className = '',
  disabled = false,
}) => (
  <label className={`min-w-0 space-y-1.5 ${className}`}>
    {label && <span className="field-label block">{label}</span>}
    <span className="relative block">
      <BriefcaseBusiness className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-vig-text-muted" />
      <select
        value={value}
        onChange={(event) => onChange(event.target.value)}
        disabled={disabled || loading}
        className="h-9 w-full min-w-0 cursor-pointer appearance-none rounded-lg border border-vig-border bg-vig-bg/65 pl-9 pr-8 text-xs text-vig-text-primary outline-none transition-colors focus:border-vig-accent/70 focus:ring-2 focus:ring-vig-accent/10 disabled:cursor-not-allowed disabled:opacity-50"
      >
        {includeAll && <option value="">{allLabel}</option>}
        {loading && investigations.length === 0 && <option value="">Loading cases…</option>}
        {!loading && investigations.length === 0 && <option value="">No cases available</option>}
        {investigations.map((investigation) => (
          <option key={investigation.id} value={investigation.id}>
            {investigation.name}
            {investigation.status && investigation.status !== 'ACTIVE' ? ` · ${investigation.status.toLowerCase()}` : ''}
          </option>
        ))}
      </select>
      <span className="pointer-events-none absolute inset-y-0 right-2.5 grid place-items-center text-vig-text-muted">
        <svg viewBox="0 0 10 6" className="h-1.5 w-2.5 fill-none stroke-current" strokeWidth="1.5">
          <path d="M1 1l4 4 4-4" />
        </svg>
      </span>
    </span>
  </label>
);

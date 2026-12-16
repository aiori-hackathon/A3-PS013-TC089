import React from 'react';

export interface TabItem {
  id: string;
  label: string;
  count?: number;
  icon?: React.ReactNode;
}

interface TabsProps {
  items: TabItem[];
  value: string;
  onChange: (id: string) => void;
  className?: string;
}

export const Tabs: React.FC<TabsProps> = ({ items, value, onChange, className = '' }) => (
  <div className={`flex min-w-0 gap-1 overflow-x-auto rounded-xl border border-vig-border bg-vig-surface/60 p-1 ${className}`}>
    {items.map((item) => {
      const active = item.id === value;
      return (
        <button
          key={item.id}
          type="button"
          onClick={() => onChange(item.id)}
          className={`flex shrink-0 items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium transition-colors ${
            active
              ? 'bg-vig-raised text-vig-text-primary shadow-[inset_0_0_0_1px_rgba(255,255,255,0.04)]'
              : 'text-vig-text-muted hover:bg-vig-surface-alt hover:text-vig-text-secondary'
          }`}
        >
          {item.icon}
          {item.label}
          {typeof item.count === 'number' && (
            <span className={`rounded-md px-1.5 py-0.5 font-mono text-[9px] ${active ? 'bg-vig-accent/15 text-vig-accent' : 'bg-vig-surface-alt text-vig-text-muted'}`}>
              {item.count}
            </span>
          )}
        </button>
      );
    })}
  </div>
);

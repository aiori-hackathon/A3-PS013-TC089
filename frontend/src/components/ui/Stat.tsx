import React from 'react';

type StatTone = 'default' | 'accent' | 'success' | 'warning' | 'danger' | 'info';

interface StatProps {
  label: string;
  value: React.ReactNode;
  detail?: React.ReactNode;
  icon?: React.ReactNode;
  tone?: StatTone;
  className?: string;
}

const toneMap: Record<StatTone, { value: string; icon: string; bar: string }> = {
  default: { value: 'text-vig-text-primary', icon: 'text-vig-text-muted bg-vig-surface-alt', bar: 'bg-vig-border-strong' },
  accent: { value: 'text-vig-accent', icon: 'text-vig-accent bg-vig-accent/10', bar: 'bg-vig-accent' },
  success: { value: 'text-vig-success', icon: 'text-vig-success bg-vig-success/10', bar: 'bg-vig-success' },
  warning: { value: 'text-vig-warning', icon: 'text-vig-warning bg-vig-warning/10', bar: 'bg-vig-warning' },
  danger: { value: 'text-vig-danger', icon: 'text-vig-danger bg-vig-danger/10', bar: 'bg-vig-danger' },
  info: { value: 'text-vig-info', icon: 'text-vig-info bg-vig-info/10', bar: 'bg-vig-info' },
};

export const Stat: React.FC<StatProps> = ({
  label,
  value,
  detail,
  icon,
  tone = 'default',
  className = '',
}) => {
  const toneStyles = toneMap[tone];
  return (
    <div className={`relative overflow-hidden rounded-xl border border-vig-border bg-vig-surface/75 p-4 ${className}`}>
      <span className={`absolute inset-x-0 top-0 h-px ${toneStyles.bar} opacity-60`} />
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="mono-label">{label}</div>
          <div className={`mt-2 font-mono text-2xl font-medium tabular ${toneStyles.value}`}>{value}</div>
          {detail && <div className="mt-1.5 truncate text-[11px] text-vig-text-muted">{detail}</div>}
        </div>
        {icon && (
          <div className={`grid h-8 w-8 shrink-0 place-items-center rounded-lg ${toneStyles.icon}`}>
            {icon}
          </div>
        )}
      </div>
    </div>
  );
};

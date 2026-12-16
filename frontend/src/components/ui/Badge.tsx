import React from 'react';

export type BadgeVariant =
  | 'CRITICAL'
  | 'HIGH'
  | 'MEDIUM'
  | 'LOW'
  | 'INFO'
  | 'MATCH'
  | 'MISMATCH'
  | 'ERROR'
  | 'ACTIVE'
  | 'ARCHIVED'
  | 'CLOSED'
  | 'PARSED'
  | 'PENDING'
  | 'FAILED'
  | 'PARTIAL'
  | 'DEFAULT';

interface BadgeProps {
  variant?: BadgeVariant | string;
  label?: string;
  children?: React.ReactNode;
  className?: string;
  size?: 'sm' | 'md';
  dot?: boolean;
}

export const Badge: React.FC<BadgeProps> = ({
  variant = 'DEFAULT',
  label,
  children,
  className = '',
  size = 'md',
  dot = false,
}) => {
  const normalized = (variant || '').toUpperCase();

  let colorClasses = 'bg-vig-surface-alt text-vig-text-secondary border-vig-border';
  let dotClass = 'bg-vig-text-muted';

  const danger = 'bg-vig-danger/10 text-vig-danger border-vig-danger/30';
  const high = 'bg-[#ffa36b]/10 text-[#ffa36b] border-[#ffa36b]/30';
  const warning = 'bg-vig-warning/10 text-vig-warning border-vig-warning/30';
  const success = 'bg-vig-success/10 text-vig-success border-vig-success/30';
  const info = 'bg-vig-info/10 text-vig-info border-vig-info/30';
  const neutral = 'bg-vig-surface-alt text-vig-text-muted border-vig-border';

  switch (normalized) {
    case 'CRITICAL':
    case 'MISMATCH':
    case 'CLOSED':
    case 'FAILED':
      colorClasses = danger;
      dotClass = 'bg-vig-danger';
      break;
    case 'HIGH':
      colorClasses = high;
      dotClass = 'bg-[#ffa36b]';
      break;
    case 'MEDIUM':
    case 'PARTIAL':
    case 'LOW':
    case 'PENDING':
    case 'ERROR':
      colorClasses = warning;
      dotClass = 'bg-vig-warning';
      break;
    case 'INFO':
      colorClasses = info;
      dotClass = 'bg-vig-info';
      break;
    case 'MATCH':
    case 'ACTIVE':
    case 'PARSED':
      colorClasses = success;
      dotClass = 'bg-vig-success';
      break;
    case 'ARCHIVED':
    case 'MANUAL':
      colorClasses = neutral;
      dotClass = 'bg-vig-text-muted';
      break;
  }

  const sizeClasses = size === 'sm' ? 'h-5 px-1.5 text-[9px]' : 'h-6 px-2 text-[9px]';

  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border font-mono font-medium uppercase tracking-[0.08em] ${sizeClasses} ${colorClasses} ${className}`}
    >
      {dot && <span className={`h-1 w-1 rounded-full ${dotClass}`} />}
      {label || children}
    </span>
  );
};

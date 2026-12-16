import React from 'react';
import { ShieldAlert } from 'lucide-react';
import { Button } from './Button';

interface EmptyStateProps {
  icon?: React.ReactNode;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  className?: string;
  compact?: boolean;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon,
  title,
  description,
  actionLabel,
  onAction,
  className = '',
  compact = false,
}) => (
  <div
    className={`animate-fade flex flex-col items-center justify-center rounded-xl border border-dashed border-vig-border bg-vig-bg/35 text-center ${
      compact ? 'p-5' : 'p-8'
    } ${className}`}
  >
    <div className={`relative grid place-items-center rounded-xl border border-vig-border bg-vig-surface-alt text-vig-accent ${compact ? 'mb-2 h-10 w-10' : 'mb-3 h-14 w-14'}`}>
      {icon || <ShieldAlert className={compact ? 'h-5 w-5' : 'h-6 w-6'} strokeWidth={1.6} />}
    </div>
    <h4 className="text-sm font-semibold text-vig-text-primary">{title}</h4>
    <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-vig-text-muted">{description}</p>
    {actionLabel && onAction && (
      <Button onClick={onAction} size="sm" className="mt-4">
        {actionLabel}
      </Button>
    )}
  </div>
);

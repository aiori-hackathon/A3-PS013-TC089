import React from 'react';

interface LoadingSpinnerProps {
  label?: string;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

export const LoadingSpinner: React.FC<LoadingSpinnerProps> = ({
  label = 'Loading forensic telemetry...',
  size = 'md',
  className = '',
}) => {
  const dimensions = {
    sm: 'h-6 w-6',
    md: 'h-10 w-10',
    lg: 'h-14 w-14',
  }[size];

  return (
    <div
      className={`flex flex-col items-center justify-center gap-4 p-8 ${className}`}
      role="status"
      aria-live="polite"
    >
      <div className={`relative ${dimensions}`}>
        <span className="absolute inset-0 rounded-full border border-vig-border" />
        <span
          className="absolute inset-0 rounded-full border-2 border-transparent border-t-vig-accent"
          style={{ animation: 'vig-spin 0.9s linear infinite' }}
        />
        <span
          className="absolute inset-[3px] rounded-full border border-transparent border-b-vig-info/70"
          style={{ animation: 'vig-spin 1.6s linear infinite reverse' }}
        />
        <span className="absolute inset-0 grid place-items-center">
          <span className="h-1 w-1 rounded-full bg-vig-accent shadow-[0_0_10px_2px_rgba(63,155,255,0.7)]" />
        </span>
      </div>
      {label && <p className="font-mono text-[11px] tracking-[0.08em] uppercase text-vig-text-muted">{label}</p>}
    </div>
  );
};

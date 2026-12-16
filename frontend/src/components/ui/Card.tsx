import React from 'react';

interface CardProps extends React.HTMLAttributes<HTMLDivElement> {
  children: React.ReactNode;
  className?: string;
  glow?: boolean;
  hover?: boolean;
}

export const Card: React.FC<CardProps> = ({
  children,
  className = '',
  glow = false,
  hover = true,
  ...props
}) => (
  <div
    className={`relative rounded-xl border bg-vig-surface/75 backdrop-blur-[1px] ${
      glow ? 'border-vig-accent/35' : 'border-vig-border'
    } ${hover ? 'vig-card' : ''} ${className}`}
    {...props}
  >
    {children}
  </div>
);

export const CardHeader: React.FC<{
  title: string | React.ReactNode;
  subtitle?: string | React.ReactNode;
  eyebrow?: string | React.ReactNode;
  action?: React.ReactNode;
  className?: string;
}> = ({ title, subtitle, eyebrow, action, className = '' }) => (
  <div className={`flex flex-wrap items-start justify-between gap-3 border-b border-vig-border px-4 py-3.5 ${className}`}>
    <div className="min-w-0">
      {eyebrow && <div className="mono-label mb-1.5">{eyebrow}</div>}
      <h3 className="flex items-center gap-2 text-sm font-semibold text-vig-text-primary">{title}</h3>
      {subtitle && <p className="mt-1 max-w-2xl text-xs leading-relaxed text-vig-text-muted">{subtitle}</p>}
    </div>
    {action && <div className="action-row">{action}</div>}
  </div>
);

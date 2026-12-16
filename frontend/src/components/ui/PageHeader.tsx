import React from 'react';

interface PageHeaderProps {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: React.ReactNode;
  meta?: React.ReactNode;
}

export const PageHeader: React.FC<PageHeaderProps> = ({
  eyebrow,
  title,
  description,
  actions,
  meta,
}) => (
  <header className="flex flex-col gap-4 border-b border-vig-border pb-5 lg:flex-row lg:items-end lg:justify-between">
    <div className="min-w-0">
      {eyebrow && <div className="mono-label mb-2">{eyebrow}</div>}
      <h1 className="display-title text-3xl text-vig-text-primary sm:text-[2.15rem]">{title}</h1>
      {description && <p className="mt-2 max-w-3xl text-sm leading-relaxed text-vig-text-secondary">{description}</p>}
      {meta && <div className="mt-3 flex flex-wrap items-center gap-2">{meta}</div>}
    </div>
    {actions && <div className="action-row shrink-0">{actions}</div>}
  </header>
);

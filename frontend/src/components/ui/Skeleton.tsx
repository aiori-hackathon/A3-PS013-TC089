import React from 'react';

interface SkeletonProps {
  className?: string;
}

export const Skeleton: React.FC<SkeletonProps> = ({ className = '' }) => (
  <div
    className={`animate-pulse rounded-lg border border-vig-border bg-vig-surface/60 ${className}`}
    aria-hidden="true"
  />
);

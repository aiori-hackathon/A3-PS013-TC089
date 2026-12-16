import React from 'react';

interface SeverityData {
  severity: string;
  count: number;
}

interface SeverityChartProps {
  data: SeverityData[];
  height?: number;
}

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const;

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#ff6b81',
  HIGH: '#ffa36b',
  MEDIUM: '#ffc46b',
  LOW: '#6bc8ff',
  INFO: '#c8fa6b',
  UNKNOWN: '#6c7585',
};

export const SeverityChart: React.FC<SeverityChartProps> = ({ data }) => {
  const counts = new Map((data || []).map((item) => [item.severity.toUpperCase(), item.count]));
  const total = (data || []).reduce((sum, item) => sum + item.count, 0);

  if (total === 0) {
    return (
      <div className="flex h-24 items-center justify-center text-xs text-vig-text-muted">
        No severity data yet
      </div>
    );
  }

  const rows = SEVERITY_ORDER.filter(
    (severity) => (counts.get(severity) ?? 0) > 0 || counts.has(severity)
  );

  return (
    <div className="space-y-2.5">
      {rows.map((severity) => {
        const count = counts.get(severity) ?? 0;
        const share = total > 0 ? (count / total) * 100 : 0;
        return (
          <div key={severity} className="space-y-1">
            <div className="flex items-center justify-between font-mono text-[11px]">
              <span className="text-vig-text-secondary">{severity}</span>
              <span className="tabular-nums text-vig-text-muted">
                {count.toLocaleString()}
                <span className="ml-1.5 text-[10px] text-vig-text-muted">
                  {share.toFixed(share >= 10 ? 0 : 1)}%
                </span>
              </span>
            </div>
            <div className="h-1.5 overflow-hidden rounded-full bg-vig-bg">
              <div
                className="h-full"
                style={{
                  width: `${Math.max(share, count > 0 ? 1.5 : 0)}%`,
                  backgroundColor: SEVERITY_COLORS[severity],
                }}
              />
            </div>
          </div>
        );
      })}
      <div className="flex items-center justify-between border-t border-vig-border pt-2 font-mono text-[10px] text-vig-text-muted">
        <span>Total classified</span>
        <span className="tabular-nums">{total.toLocaleString()}</span>
      </div>
    </div>
  );
};

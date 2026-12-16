import React from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts';

interface ComparisonMetric {
  metric: string;
  Manual: number;
  Vigilance: number;
}

interface TriageComparisonProps {
  data: ComparisonMetric[];
  height?: number;
}

export const TriageComparisonChart: React.FC<TriageComparisonProps> = ({
  data,
  height = 280,
}) => {
  return (
    <div className="w-full" style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          data={data}
          margin={{ top: 20, right: 30, left: 10, bottom: 5 }}
        >
          <CartesianGrid strokeDasharray="2 6" stroke="#232833" vertical={false} />
          <XAxis
            dataKey="metric"
            stroke="#6c7585"
            tick={{ fontSize: 12, fill: '#a2aab8' }}
          />
          <YAxis
            stroke="#6c7585"
            width={56}
            tickMargin={6}
            tick={{ fontSize: 12, fill: '#a2aab8' }}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: '#0d0f13',
              borderColor: '#232833',
              borderRadius: '10px',
              color: '#f4f6f9',
              fontSize: '12px',
              fontFamily: 'monospace',
            }}
          />
          <Legend
            verticalAlign="top"
            height={36}
            formatter={(value: string) => (
              <span className="text-xs font-mono text-vig-text-secondary">{value}</span>
            )}
          />
          <Bar dataKey="Manual" fill="#343c4b" radius={[4, 4, 0, 0]} animationDuration={700} />
          <Bar dataKey="Vigilance" fill="#c8fa6b" radius={[4, 4, 0, 0]} animationDuration={800} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};

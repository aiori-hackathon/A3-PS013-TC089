import React from 'react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';

interface TimeData {
  date: string;
  count: number;
}

interface EventsOverTimeProps {
  data: TimeData[];
  height?: number;
}

export const EventsOverTime: React.FC<EventsOverTimeProps> = ({
  data,
  height = 260,
}) => {
  const chartData = data && data.length > 0 ? data : [];

  if (chartData.length === 0) {
    return (
      <div className="flex h-56 items-center justify-center text-xs text-vig-text-muted">
        No event history yet
      </div>
    );
  }

  return (
    <div className="w-full" style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={chartData} margin={{ top: 10, right: 10, left: 8, bottom: 0 }}>
          <defs>
            <linearGradient id="eventGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#c8fa6b" stopOpacity={0.4} />
              <stop offset="95%" stopColor="#c8fa6b" stopOpacity={0.0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="2 6" stroke="#232833" vertical={false} />
          <XAxis
            dataKey="date"
            stroke="#6c7585"
            tick={{ fontSize: 12, fill: '#a2aab8' }}
            tickLine={{ stroke: '#232833' }}
          />
          <YAxis
            stroke="#6c7585"
            width={44}
            tickMargin={6}
            tick={{ fontSize: 12, fill: '#a2aab8' }}
            tickLine={{ stroke: '#232833' }}
            allowDecimals={false}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: '#0d0f13',
              borderColor: '#232833',
              borderRadius: '10px',
              color: '#f4f6f9',
              fontSize: '12px',
              fontFamily: 'IBM Plex Mono, monospace',
            }}
            labelStyle={{ color: '#a2aab8', fontWeight: 500 }}
          />
          <Area
            type="monotone"
            dataKey="count"
            name="Events"
            stroke="#c8fa6b"
            strokeWidth={2}
            fillOpacity={1}
            fill="url(#eventGradient)"
            animationDuration={900}
            animationEasing="ease-out"
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
};

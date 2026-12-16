import React from 'react';
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';

type NoticeTone = 'info' | 'success' | 'warning' | 'danger';

interface NoticeProps {
  tone?: NoticeTone;
  title?: string;
  children: React.ReactNode;
  className?: string;
}

const toneMap: Record<NoticeTone, { wrap: string; icon: string; iconWrap: string }> = {
  info: {
    wrap: 'border-vig-info/20 bg-vig-info/[0.055]',
    icon: 'text-vig-info',
    iconWrap: 'bg-vig-info/10',
  },
  success: {
    wrap: 'border-vig-success/20 bg-vig-success/[0.055]',
    icon: 'text-vig-success',
    iconWrap: 'bg-vig-success/10',
  },
  warning: {
    wrap: 'border-vig-warning/20 bg-vig-warning/[0.055]',
    icon: 'text-vig-warning',
    iconWrap: 'bg-vig-warning/10',
  },
  danger: {
    wrap: 'border-vig-danger/20 bg-vig-danger/[0.055]',
    icon: 'text-vig-danger',
    iconWrap: 'bg-vig-danger/10',
  },
};

export const Notice: React.FC<NoticeProps> = ({ tone = 'info', title, children, className = '' }) => {
  const styles = toneMap[tone];
  const Icon = tone === 'success' ? CheckCircle2 : tone === 'warning' ? AlertTriangle : tone === 'danger' ? ShieldAlert : Info;
  return (
    <div className={`flex gap-3 rounded-xl border p-3.5 ${styles.wrap} ${className}`}>
      <div className={`grid h-7 w-7 shrink-0 place-items-center rounded-lg ${styles.iconWrap} ${styles.icon}`}>
        <Icon className="h-3.5 w-3.5" />
      </div>
      <div className="min-w-0">
        {title && <div className="text-xs font-semibold text-vig-text-primary">{title}</div>}
        <div className={`text-xs leading-relaxed text-vig-text-secondary ${title ? 'mt-1' : ''}`}>{children}</div>
      </div>
    </div>
  );
};

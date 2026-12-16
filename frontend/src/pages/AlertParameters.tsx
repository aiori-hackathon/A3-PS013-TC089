import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  BarChart3,
  Bot,
  Database,
  ListChecks,
  RefreshCw,
  Scale,
  ShieldCheck,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { aiApi } from '../services/api';
import type { AlertParameterRegistry } from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Stat } from '../components/ui/Stat';

const WEIGHT_LABELS: Record<string, string> = {
  anomaly: 'Anomaly score',
  low_confidence: 'Low-confidence penalty',
  category_prior: 'Learned category prior',
  max_event_risk: 'Maximum event risk',
  mean_event_risk: 'Mean event risk',
  peak_anomaly: 'Peak anomaly',
  sequence_context: 'Sequence context',
  confidence_prior: 'Confidence-weighted prior',
};

function humanize(value: string): string {
  return value.replace(/_/g, ' ').replace(/\b\w/g, (char) => char.toUpperCase());
}

function weightRows(weights: Record<string, number>) {
  return Object.entries(weights).map(([key, value]) => (
    <div key={key} className="flex items-center justify-between gap-3 border-b border-vig-border/70 py-1.5 last:border-0">
      <span className="text-[10px] text-vig-text-muted">{WEIGHT_LABELS[key] || humanize(key)}</span>
      <span className="font-mono text-[10px] font-medium text-vig-info">{value.toFixed(2)}</span>
    </div>
  ));
}

export const AlertParameters: React.FC = () => {
  const [params, setParams] = useState<AlertParameterRegistry | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async (notify = true) => {
    try {
      const res = await aiApi.alertParameters();
      setParams(res.data);
      if (notify) toast.success('Alert parameter registry refreshed');
    } catch {
      if (notify) toast.error('Failed to load alert parameters');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load(false);
  }, [load]);

  const refresh = () => {
    setRefreshing(true);
    load();
  };

  if (loading) return <LoadingSpinner label="Loading published alert parameters..." />;

  if (!params) {
    return (
      <Card className="border-vig-danger/35" hover={false}>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2 font-mono text-xs text-vig-danger">
            <AlertTriangle className="h-4 w-4" />
            Alert parameter registry is unavailable. Check the backend AI service.
          </div>
          <Button variant="secondary" size="sm" loading={refreshing} icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={refresh}>Retry</Button>
        </div>
      </Card>
    );
  }

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Detection / Model governance"
        title="Alert parameters"
        description="Exact decision rules behind every event outcome and chain alert, resolved from the active environment and model artifacts."
        actions={
          <div className="flex items-center gap-2">
            <Button variant="secondary" loading={refreshing} icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={refresh}>Refresh</Button>
            <Badge variant="MATCH" size="sm" label={`Registry v${params.version}`} />
          </div>
        }
        meta={
          <>
            <Badge variant="INFO" size="sm" label="Read-only registry" />
            <span className="font-mono text-[10px] text-vig-text-muted">Published thresholds and weights</span>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <Stat label="Registry version" value={`v${params.version}`} icon={<ShieldCheck className="h-4 w-4" />} tone="accent" detail="Published configuration" />
        <Stat label="Event weights" value={Object.keys(params.event.risk_weights).length} icon={<Scale className="h-4 w-4" />} tone="info" detail="Risk scoring inputs" />
        <Stat label="Severity bands" value={Object.keys(params.chain.severity_thresholds).length} icon={<BarChart3 className="h-4 w-4" />} tone="warning" detail="Chain alert thresholds" />
        <Stat label="Evaluation caveats" value={params.caveats.length} icon={<AlertTriangle className="h-4 w-4" />} tone={params.caveats.length > 0 ? 'danger' : 'default'} detail="Published limitations" />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card hover={false}>
          <CardHeader
            title={<><Bot className="h-4 w-4 text-vig-info" />Event outcome model</>}
            subtitle={params.event.model}
            eyebrow="Event level"
            action={<Badge variant="INFO" size="sm" label="Per event" />}
          />

          <div className="space-y-3 font-mono text-[10px]">
            <div className="rounded-xl border border-vig-border bg-vig-bg/55 p-3">
              <div className="mono-label mb-1">Risk formula</div>
              <code className="block whitespace-pre-wrap break-words font-mono text-[10px] leading-relaxed text-vig-info">{params.event.risk_formula}</code>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-3">
                <div className="mono-label mb-1.5">Weights</div>
                {weightRows(params.event.risk_weights)}
              </div>
              <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-3">
                <div className="mono-label mb-1.5">Outcome thresholds</div>
                <div className="flex items-center justify-between border-b border-vig-border/70 py-1.5">
                  <span className="text-[10px] text-vig-text-muted">Confidence floor</span>
                  <span className="font-mono text-[10px] font-medium text-vig-warning">{params.event.confidence_floor.toFixed(2)}</span>
                </div>
                {Object.entries(params.event.outcome_thresholds).map(([name, value]) => (
                  <div key={name} className="flex items-center justify-between border-b border-vig-border/70 py-1.5 last:border-0">
                    <span className="text-[10px] text-vig-text-muted">{humanize(name)}</span>
                    <span className="font-mono text-[10px] font-medium text-vig-info">{value.toFixed(2)}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-3">
              <div className="mono-label mb-1.5">Inputs</div>
              <ul className="space-y-1.5 font-sans text-[11px] leading-relaxed text-vig-text-secondary">
                {params.event.inputs.map((input) => (
                  <li key={input} className="flex gap-2">
                    <span className="font-mono text-vig-info">›</span>
                    {input}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </Card>

        <Card hover={false}>
          <CardHeader
            title={<><BarChart3 className="h-4 w-4 text-vig-success" />Temporal chain model</>}
            subtitle={params.chain.model}
            eyebrow="Incident level"
            action={<Badge variant="HIGH" size="sm" label="Chain level" />}
          />

          <div className="space-y-3 font-mono text-[10px]">
            <div className="rounded-xl border border-vig-border bg-vig-bg/55 p-3">
              <div className="mono-label mb-1">Chain risk formula</div>
              <code className="block whitespace-pre-wrap break-words font-mono text-[10px] leading-relaxed text-vig-success">{params.chain.chain_risk_formula}</code>
            </div>

            <div className="rounded-xl border border-vig-border bg-vig-bg/55 p-3">
              <div className="mono-label mb-1">Per-event risk inside the chain</div>
              <code className="block whitespace-pre-wrap break-words font-mono text-[10px] leading-relaxed text-vig-text-secondary">{params.chain.event_risk_formula}</code>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-3">
                <div className="mono-label mb-1.5">Chain weights</div>
                {weightRows(params.chain.score_weights)}
              </div>
              <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-3">
                <div className="mono-label mb-1.5">Severity thresholds</div>
                <div className="flex items-center justify-between border-b border-vig-border/70 py-1.5">
                  <span className="text-[10px] text-vig-text-muted">Minimum alert score</span>
                  <span className="font-mono text-[10px] font-medium text-vig-warning">{params.chain.minimum_alert_score.toFixed(2)}</span>
                </div>
                {Object.entries(params.chain.severity_thresholds).map(([name, value]) => (
                  <div key={name} className="flex items-center justify-between border-b border-vig-border/70 py-1.5 last:border-0">
                    <span className="text-[10px] text-vig-text-muted">{humanize(name)}</span>
                    <span className="font-mono text-[10px] font-medium text-vig-success">{value.toFixed(2)}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-3">
                <div className="mono-label mb-1.5">Flagging</div>
                {Object.entries(params.chain.flagging).map(([key, value]) => (
                  <div key={key} className="flex items-center justify-between gap-2 py-1.5">
                    <span className="text-[10px] text-vig-text-muted">{humanize(key)}</span>
                    <span className="text-right font-mono text-[10px] text-vig-text-primary">{String(value)}</span>
                  </div>
                ))}
              </div>
              <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-3">
                <div className="mono-label mb-1.5">Linking & suppression</div>
                {Object.entries(params.chain.linking).map(([key, value]) => (
                  <div key={key} className="flex items-center justify-between gap-2 py-1.5">
                    <span className="text-[10px] text-vig-text-muted">{humanize(key)}</span>
                    <span className="break-words text-right font-mono text-[10px] text-vig-text-primary">{String(value)}</span>
                  </div>
                ))}
                {Object.entries(params.chain.suppression).map(([key, value]) => (
                  <div key={key} className="flex items-center justify-between gap-2 border-t border-vig-border/60 py-1.5">
                    <span className="text-[10px] text-vig-text-muted">{humanize(key)}</span>
                    <span className="break-words text-right font-mono text-[10px] text-vig-text-primary">{String(value)}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card hover={false}>
          <CardHeader
            title={<><Database className="h-4 w-4 text-vig-success" />Runtime & data sources</>}
            subtitle="Values resolved from the active environment and model artifacts."
            eyebrow="Resolved environment"
            action={<Badge variant="MATCH" size="sm" label={`${Object.keys(params.runtime).length + Object.keys(params.data_sources).length} value(s)`} />}
          />
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {Object.entries(params.runtime).map(([key, value]) => (
              <div key={key} className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
                <div className="mono-label">{humanize(key)}</div>
                <div className="mt-1 break-words font-mono text-[10px] text-vig-text-primary">{String(value)}</div>
              </div>
            ))}
            {Object.entries(params.data_sources).map(([key, value]) => (
              <div key={key} className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
                <div className="mono-label">{humanize(key)}</div>
                <div className="mt-1 break-words font-mono text-[10px] text-vig-text-secondary">{value}</div>
              </div>
            ))}
          </div>
        </Card>

        <Card hover={false}>
          <CardHeader
            title={<><ListChecks className="h-4 w-4 text-vig-warning" />Evaluation caveats</>}
            subtitle="What the published parameters and metrics do not claim."
            eyebrow="Limitations"
            action={<Badge variant="MEDIUM" size="sm" label={`${params.caveats.length} caveat(s)`} />}
          />
          <ul className="space-y-2">
            {params.caveats.map((caveat) => (
              <li key={caveat} className="flex gap-2 rounded-lg border border-vig-border bg-vig-bg/45 p-2.5 text-[11px] leading-relaxed text-vig-text-secondary">
                <span className="shrink-0 font-mono text-vig-warning">›</span>
                {caveat}
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <Notice tone="info" title="Read-only governance">
        This registry is published by the backend AI service. Changing thresholds requires a model or configuration deployment, not a client-side edit.
      </Notice>
    </div>
  );
};

export default AlertParameters;

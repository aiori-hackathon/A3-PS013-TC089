import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Cpu,
  Database,
  FileText,
  FolderOpen,
  Plus,
  Radio,
  RefreshCw,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { dashboardApi, investigationsApi, aiApi, integrityApi, liveApi } from '../services/api';
import type {
  AIModelStatus,
  DashboardStats,
  LiveWorkerStatus,
  RTMStatus,
} from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Modal } from '../components/ui/Modal';
import { Input } from '../components/ui/Input';
import { Select } from '../components/ui/Select';
import { Textarea } from '../components/ui/Textarea';
import { EmptyState } from '../components/ui/EmptyState';
import { Skeleton } from '../components/ui/Skeleton';
import { AnimatedNumber } from '../components/ui/AnimatedNumber';
import { HashDisplay } from '../components/ui/HashDisplay';
import { PageHeader } from '../components/ui/PageHeader';
import { Stat } from '../components/ui/Stat';
import { Notice } from '../components/ui/Notice';
import { SeverityChart } from '../components/charts/SeverityChart';
import { EventsOverTime } from '../components/charts/EventsOverTime';
import { INVESTIGATION_CATEGORIES } from '../utils/constants';
import { formatDate, formatBytes } from '../utils/formatters';

interface RuntimeState {
  ai: AIModelStatus | null;
  rtm: RTMStatus | null;
  live: LiveWorkerStatus | null;
  updatedAt: string | null;
}

const EMPTY_STATS: DashboardStats = {
  total_investigations: 0,
  total_evidence_files: 0,
  total_events: 0,
  parsed_ok: 0,
  parsed_failed: 0,
  integrity_verified: 0,
  suspicious_events: 0,
  recent_investigations: [],
  recent_evidence: [],
  events_by_severity: [],
  events_by_category: [],
  events_over_time: [],
};

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const;
const SEVERITY_TONE: Record<string, string> = {
  CRITICAL: 'bg-vig-danger',
  HIGH: 'bg-[#ffa36b]',
  MEDIUM: 'bg-vig-warning',
  LOW: 'bg-vig-info',
  INFO: 'bg-vig-accent',
};
const SEVERITY_TEXT: Record<string, string> = {
  CRITICAL: 'text-vig-danger',
  HIGH: 'text-[#ffa36b]',
  MEDIUM: 'text-vig-warning',
  LOW: 'text-vig-info',
  INFO: 'text-vig-accent',
};

export const Dashboard: React.FC = () => {
  const navigate = useNavigate();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [sampledAt, setSampledAt] = useState<string>(() => new Date().toISOString());
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [backendReachable, setBackendReachable] = useState(true);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [runtime, setRuntime] = useState<RuntimeState>({
    ai: null,
    rtm: null,
    live: null,
    updatedAt: null,
  });
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [category, setCategory] = useState<string>(INVESTIGATION_CATEGORIES[0]);

  const loadStats = useCallback(async () => {
    try {
      const response = await dashboardApi.getStats();
      setStats(response.data);
      setSampledAt(new Date().toISOString());
      setBackendReachable(true);
    } catch {
      setStats(EMPTY_STATS);
      setBackendReachable(false);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadRuntime = useCallback(async () => {
    const [aiResult, rtmResult, liveResult] = await Promise.allSettled([
      aiApi.status(),
      integrityApi.runtime(),
      liveApi.status(),
    ]);
    setRuntime({
      ai: aiResult.status === 'fulfilled' ? aiResult.value.data : null,
      rtm: rtmResult.status === 'fulfilled' ? rtmResult.value.data : null,
      live: liveResult.status === 'fulfilled' ? liveResult.value.data : null,
      updatedAt: new Date().toISOString(),
    });
  }, []);

  useEffect(() => {
    loadStats();
    loadRuntime();
  }, [loadStats, loadRuntime]);

  const handleRefresh = async () => {
    setRefreshing(true);
    await Promise.all([loadStats(), loadRuntime()]);
    setRefreshing(false);
    toast.success('Workspace telemetry refreshed');
  };

  const handleCreateInvestigation = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!name.trim()) {
      toast.error('Investigation name is required');
      return;
    }
    try {
      setSubmitting(true);
      const response = await investigationsApi.create({
        name: name.trim(),
        description: description.trim() || undefined,
        category,
      });
      toast.success('Investigation initialized');
      setIsModalOpen(false);
      setName('');
      setDescription('');
      window.dispatchEvent(new Event('vigilance_investigations_changed'));
      loadStats();
      if (response.data?.id) navigate(`/investigations/${response.data.id}`);
    } catch {
      toast.error('Failed to create investigation');
    } finally {
      setSubmitting(false);
    }
  };

  if (loading && !stats) {
    return (
      <div className="stagger flex-1 space-y-6">
        <PageHeader eyebrow="Workspace pulse" title="Operational overview" description="Case queue, evidence intake, and detection state across the local forensic workspace." />
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {[1, 2, 3, 4, 5, 6].map((i) => (
            <Card key={i} hover={false}>
              <div className="h-24 flex flex-col gap-3 p-4">
                <Skeleton className="h-5 w-1/3" />
                <Skeleton className="h-4 w-full" />
                <Skeleton className="h-3 w-1/2" />
              </div>
            </Card>
          ))}
        </div>
        <Card hover={false}>
          <div className="h-32 flex flex-col gap-3 p-4">
            <Skeleton className="h-5 w-1/4" />
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-3 w-3/4" />
            <Skeleton className="h-3 w-1/2" />
          </div>
        </Card>
      </div>
    );
  }

  const safeStats = stats ?? EMPTY_STATS;
  const severityCounts = new Map(
    safeStats.events_by_severity.map((item) => [item.severity.toUpperCase(), item.count])
  );
  const totalParsed = safeStats.parsed_ok + safeStats.parsed_failed;
  const parseRate = totalParsed > 0 ? Math.round((safeStats.parsed_ok / totalParsed) * 100) : null;
  const hasTelemetry =
    safeStats.total_investigations > 0 ||
    safeStats.total_evidence_files > 0 ||
    safeStats.total_events > 0;

  const statusRows = [
    {
      label: 'Backend API',
      value: backendReachable ? 'Connected' : 'Unreachable',
      tone: backendReachable ? 'bg-vig-success' : 'bg-vig-danger',
      icon: Radio,
    },
    {
      label: 'Detection engine',
      value: runtime.ai ? (runtime.ai.ready ? `${runtime.ai.sequence_model || runtime.ai.model}` : 'Degraded') : 'Unknown',
      tone: runtime.ai ? (runtime.ai.ready ? 'bg-vig-success' : 'bg-vig-warning') : 'bg-vig-text-muted',
      icon: Cpu,
    },
    {
      label: 'Runtime tamper monitor',
      value: !runtime.rtm
        ? 'Not reported'
        : !runtime.rtm.enabled
          ? 'Disabled'
          : runtime.rtm.files_checked === 0
            ? 'Not checked'
            : `${runtime.rtm.files_checked} files · ${runtime.rtm.mismatches.length} issues`,
      tone: !runtime.rtm || !runtime.rtm.enabled || runtime.rtm.files_checked === 0
        ? 'bg-vig-text-muted'
        : runtime.rtm.mismatches.length === 0
          ? 'bg-vig-success'
          : 'bg-vig-danger',
      icon: ShieldCheck,
    },
    {
      label: 'Live ingest worker',
      value: runtime.live
        ? `${runtime.live.active_sources} active source${runtime.live.active_sources === 1 ? '' : 's'}`
        : 'Offline',
      tone: runtime.live?.running ? 'bg-vig-success' : 'bg-vig-text-muted',
      icon: Radio,
    },
  ];

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow={`Workspace pulse · ${formatDate(sampledAt, 'd MMM yyyy, HH:mm')}`}
        title="Operational overview"
        description="Case queue, evidence intake, and detection state across the local forensic workspace."
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />}
              onClick={handleRefresh}
              disabled={refreshing}
            >
              Refresh
            </Button>
            <Button variant="outline" size="sm" icon={<Upload className="h-3.5 w-3.5" />} onClick={() => navigate('/ingestion')}>
              Add evidence
            </Button>
            <Button size="sm" icon={<Plus className="h-3.5 w-3.5" />} onClick={() => setIsModalOpen(true)}>
              New case
            </Button>
          </>
        }
        meta={
          <>
            <Badge variant={backendReachable ? 'ACTIVE' : 'FAILED'} dot label={backendReachable ? 'Backend connected' : 'Backend unreachable'} />
            <span className="font-mono text-[10px] text-vig-text-muted">
              {safeStats.total_investigations} cases · {safeStats.total_events.toLocaleString()} events
            </span>
          </>
        }
      />

      {!backendReachable && (
        <Notice tone="danger" title="Backend telemetry unavailable">
          The dashboard is showing an empty local snapshot. Check the API endpoint in Settings before acting on these numbers.
        </Notice>
      )}

      <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <Stat label="Active cases" value={<AnimatedNumber value={safeStats.active_investigations ?? 0} />} detail="open investigations" icon={<FolderOpen className="h-3.5 w-3.5" />} tone="accent" />
        <Stat label="Evidence baselines" value={<AnimatedNumber value={safeStats.total_evidence_files} />} detail="sealed artifacts" icon={<Database className="h-3.5 w-3.5" />} />
        <Stat label="Parsed events" value={<AnimatedNumber value={safeStats.total_events} />} detail="normalized records" icon={<Clock className="h-3.5 w-3.5" />} tone="info" />
        <Stat label="Suspicious" value={<AnimatedNumber value={safeStats.suspicious_events} />} detail="flagged for review" icon={<AlertTriangle className="h-3.5 w-3.5" />} tone={safeStats.suspicious_events > 0 ? 'danger' : 'default'} />
        <Stat label="Verified baselines" value={<AnimatedNumber value={safeStats.integrity_verified} />} detail="hash matches" icon={<ShieldCheck className="h-3.5 w-3.5" />} tone="success" />
      </section>

      <section className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="space-y-4">
          <Card>
            <CardHeader
              title="Event velocity"
              subtitle="Normalized records across the active workspace"
              action={
                <div className="text-right">
                  <div className="font-mono text-lg text-vig-text-primary">{safeStats.total_events.toLocaleString()}</div>
                  <div className="font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">
                    {parseRate === null ? 'No parse sample' : `${parseRate}% parse success`}
                  </div>
                </div>
              }
            />
            <div className="px-4 pb-4 pt-4">
              <EventsOverTime data={safeStats.events_over_time} height={220} />
            </div>
            <div className="grid grid-cols-2 border-t border-vig-border sm:grid-cols-5">
              {SEVERITY_ORDER.map((severity, index) => {
                const count = severityCounts.get(severity) ?? 0;
                return (
                  <div key={severity} className={`relative px-3.5 py-3 ${index > 0 ? 'border-l border-vig-border' : ''} ${index === 1 ? 'border-l-0 sm:border-l' : ''} ${index >= 2 ? 'border-t border-vig-border sm:border-t-0' : ''}`}>
                    <span className={`absolute inset-x-3.5 top-0 h-px ${SEVERITY_TONE[severity]}`} />
                    <div className="mono-label">{severity}</div>
                    <div className={`mt-1 font-mono text-lg tabular ${count > 0 ? SEVERITY_TEXT[severity] : 'text-vig-text-muted'}`}>
                      {count.toLocaleString()}
                    </div>
                  </div>
                );
              })}
            </div>
          </Card>

          <Card>
            <CardHeader
              title="Case queue"
              subtitle="Most recently active investigations"
              action={
                <Button variant="ghost" size="sm" onClick={() => navigate('/investigations')} icon={<ArrowUpRight className="h-3.5 w-3.5" />}>
                  All cases
                </Button>
              }
            />
            {safeStats.recent_investigations.length === 0 ? (
              <div className="p-4">
                <EmptyState compact icon={<FolderOpen className="h-5 w-5" />} title="No investigations in the queue" description="Create a case or load a demo scenario to begin reviewing evidence." actionLabel="Create investigation" onAction={() => setIsModalOpen(true)} />
              </div>
            ) : (
              <div className="divide-y divide-vig-border/80">
                {safeStats.recent_investigations.map((investigation) => (
                  <button key={investigation.id} onClick={() => navigate(`/investigations/${investigation.id}`)} className="group flex w-full items-center justify-between gap-4 px-4 py-3 text-left transition-colors hover:bg-vig-accent/[0.04]">
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-vig-border bg-vig-bg text-vig-text-muted transition-colors group-hover:border-vig-accent/35 group-hover:text-vig-accent">
                        <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.7} />
                      </span>
                      <div className="min-w-0">
                        <h4 className="truncate text-xs font-semibold text-vig-text-primary group-hover:text-vig-accent">{investigation.name}</h4>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-vig-text-muted">
                          <span>{investigation.category}</span>
                          <span className="text-vig-border-strong">/</span>
                          <span>{formatDate(investigation.created_at, 'd MMM yyyy')}</span>
                          <span className="font-mono">{investigation.evidence_count ?? 0} files · {investigation.event_count ?? 0} events</span>
                        </div>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <Badge variant={investigation.status} label={investigation.status} size="sm" />
                      <ArrowUpRight className="h-3.5 w-3.5 text-vig-text-muted opacity-0 transition-opacity group-hover:opacity-100" />
                    </div>
                  </button>
                ))}
              </div>
            )}
          </Card>
        </div>

        <div className="space-y-4">
          <Card>
            <CardHeader title="System state" subtitle="Live service telemetry" action={<button type="button" onClick={loadRuntime} className="grid h-7 w-7 place-items-center rounded-lg border border-vig-border text-vig-text-muted transition-colors hover:border-vig-border-strong hover:text-vig-text-secondary" title="Refresh service telemetry"><RefreshCw className="h-3.5 w-3.5" /></button>} />
            <div className="divide-y divide-vig-border/80 px-4">
              {statusRows.map((row) => {
                const Icon = row.icon;
                return (
                  <div key={row.label} className="flex items-center justify-between gap-3 py-2.5">
                    <div className="flex min-w-0 items-center gap-2 text-vig-text-secondary">
                      <Icon className="h-3.5 w-3.5 shrink-0 text-vig-text-muted" strokeWidth={1.7} />
                      <span className="text-[11px]">{row.label}</span>
                    </div>
                    <div className="flex min-w-0 items-center gap-2">
                      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${row.tone}`} />
                      <span className="max-w-[150px] truncate font-mono text-[10px] text-vig-text-secondary">{row.value}</span>
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="px-4 py-2.5 font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">
              {runtime.updatedAt ? `Sampled ${formatDate(runtime.updatedAt, 'HH:mm:ss')}` : 'Awaiting telemetry'}
            </div>
          </Card>

          <Card>
            <CardHeader title="Severity mix" subtitle="Where review attention sits" />
            <div className="p-4"><SeverityChart data={safeStats.events_by_severity} /></div>
          </Card>

          <Card>
            <CardHeader title="Recent evidence" subtitle="Sealed with a signed manifest" action={<Button variant="ghost" size="sm" onClick={() => navigate('/evidence')} icon={<ArrowUpRight className="h-3.5 w-3.5" />}>All</Button>} />
            {safeStats.recent_evidence.length === 0 ? (
              <div className="p-4"><EmptyState compact icon={<Database className="h-5 w-5" />} title="No evidence ingested" description="Ingest log files to generate a cryptographic baseline and chain of custody." actionLabel="Ingest files" onAction={() => navigate('/ingestion')} /></div>
            ) : (
              <div className="divide-y divide-vig-border/80 px-4">
                {safeStats.recent_evidence.map((evidence) => (
                  <div key={evidence.id} className="py-3">
                    <div className="flex items-center justify-between gap-4">
                      <div className="flex min-w-0 items-center gap-2">
                        <FileText className="h-3.5 w-3.5 shrink-0 text-vig-text-muted" strokeWidth={1.7} />
                        <span className="truncate text-[11px] font-medium text-vig-text-secondary">{evidence.original_filename}</span>
                      </div>
                      <span className="shrink-0 font-mono text-[10px] text-vig-text-muted">{formatBytes(evidence.file_size)}</span>
                    </div>
                    <div className="mt-1.5 flex items-center justify-between gap-3">
                      <HashDisplay hash={evidence.sha256_hash} truncate />
                      <span className="shrink-0 font-mono text-[9px] text-vig-text-muted">{formatDate(evidence.upload_timestamp, 'MM-dd HH:mm')}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      </section>

      {!hasTelemetry && (
        <Card className="p-4" hover={false}>
          <div className="flex flex-col items-start gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-semibold text-vig-text-primary">
                <CheckCircle2 className="h-4 w-4 text-vig-success" strokeWidth={1.8} />
                Workspace is empty
              </h3>
              <p className="mt-1 text-xs text-vig-text-secondary">Load a benchmark scenario or ingest logs to populate the case queue and telemetry.</p>
            </div>
            <div className="action-row">
              <Button size="sm" onClick={() => navigate('/investigations')}>Browse scenarios</Button>
              <Button variant="secondary" size="sm" onClick={() => navigate('/ingestion')}>Ingest a log file</Button>
            </div>
          </div>
        </Card>
      )}

      <Modal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} title="Start a new investigation" description="Create a case boundary for evidence, detections, and collaboration.">
        <form onSubmit={handleCreateInvestigation} className="space-y-4">
          <Input label="Case name" placeholder="e.g. Unauthorized access — finance workstation" value={name} onChange={(event) => setName(event.target.value)} required autoFocus />
          <Select label="Category" value={category} onChange={(event) => setCategory(event.target.value)} options={INVESTIGATION_CATEGORIES.map((item) => ({ value: item, label: item }))} />
          <Textarea label="Case notes" rows={3} placeholder="What triggered this case, and what is in scope?" value={description} onChange={(event) => setDescription(event.target.value)} />
          <div className="flex justify-end gap-2 border-t border-vig-border pt-4">
            <Button type="button" variant="secondary" onClick={() => setIsModalOpen(false)}>Cancel</Button>
            <Button type="submit" loading={submitting}>Create case</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};

export default Dashboard;

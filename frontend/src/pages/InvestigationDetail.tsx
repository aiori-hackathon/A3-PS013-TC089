import React, { useState, useEffect, useCallback } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Archive,
  ArchiveRestore,
  Clock,
  Code,
  Database,
  Download,
  FileCode,
  FileSpreadsheet,
  FileText,
  FolderOpen,
  HardDrive,
  MessageSquare,
  Search,
  ShieldCheck,
  Tag,
  Trash2,
  Upload,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { investigationsApi, evidenceApi, getBackendRootUrl } from '../services/api';
import type {
  Investigation,
  EvidenceFile,
  Event,
  DetectionAlert,
  ReportItem,
  ProcessingSummary,
} from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Modal } from '../components/ui/Modal';
import { Input } from '../components/ui/Input';
import { Select } from '../components/ui/Select';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';
import { EmptyState } from '../components/ui/EmptyState';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Stat } from '../components/ui/Stat';
import { Tabs } from '../components/ui/Tabs';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/ui/Table';
import { HashDisplay } from '../components/ui/HashDisplay';
import { formatDate, formatBytes } from '../utils/formatters';

type TabType = 'overview' | 'evidence' | 'events' | 'alerts' | 'reports';

export const InvestigationDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [activeTab, setActiveTab] = useState<TabType>('overview');
  const [investigation, setInvestigation] = useState<Investigation | null>(null);
  const [evidenceList, setEvidenceList] = useState<EvidenceFile[]>([]);
  const [eventsList, setEventsList] = useState<Event[]>([]);
  const [alertsList, setAlertsList] = useState<DetectionAlert[]>([]);
  const [reportsList, setReportsList] = useState<ReportItem[]>([]);
  const [processingSummary, setProcessingSummary] = useState<ProcessingSummary | null>(null);

  const [loading, setLoading] = useState(true);
  const [generatingReport, setGeneratingReport] = useState<string | null>(null);
  const [verifyingEvidenceId, setVerifyingEvidenceId] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [caseActionLoading, setCaseActionLoading] = useState<'archive' | 'delete' | null>(null);

  // Events filtering
  const [eventSearch, setEventSearch] = useState('');
  const [eventSeverity, setEventSeverity] = useState('ALL');
  const [eventPage, setEventPage] = useState(1);
  const [totalEvents, setTotalEvents] = useState(0);
  const [eventTotalPages, setEventTotalPages] = useState(1);

  // Raw Event Modal
  const [selectedRawEvent, setSelectedRawEvent] = useState<Event | null>(null);

  const loadInvestigationData = useCallback(async () => {
    if (!id) return;
    try {
      setLoading(true);
      const [invRes, evRes, summaryRes, alertsRes, reportsRes] = await Promise.allSettled([
        investigationsApi.get(id),
        investigationsApi.getEvidence(id),
        investigationsApi.getProcessingSummary(id),
        investigationsApi.getAlerts(id),
        investigationsApi.getReports(id),
      ]);

      if (invRes.status === 'fulfilled') setInvestigation(invRes.value.data);
      if (evRes.status === 'fulfilled') setEvidenceList(Array.isArray(evRes.value.data) ? evRes.value.data : []);
      if (summaryRes.status === 'fulfilled') setProcessingSummary(summaryRes.value.data);
      if (alertsRes.status === 'fulfilled') setAlertsList(Array.isArray(alertsRes.value.data) ? alertsRes.value.data : []);
      if (reportsRes.status === 'fulfilled') setReportsList(Array.isArray(reportsRes.value.data) ? reportsRes.value.data : []);
    } catch {
      toast.error('Failed to load investigation details');
    } finally {
      setLoading(false);
    }
  }, [id]);

  const loadEvents = useCallback(async () => {
    if (!id) return;
    try {
      const res = await investigationsApi.getEvents(id, {
        search: eventSearch || undefined,
        severity: eventSeverity === 'ALL' ? undefined : eventSeverity,
        page: eventPage,
        page_size: 50,
      });

      if (res.data && 'events' in res.data) {
        setEventsList(res.data.events || []);
        setTotalEvents(res.data.total || (res.data.events || []).length);
        setEventTotalPages(
          res.data.total_pages ||
            Math.max(1, Math.ceil((res.data.total || 0) / 50))
        );
      } else if (Array.isArray(res.data)) {
        setEventsList(res.data);
        setTotalEvents(res.data.length);
        setEventTotalPages(1);
      }
    } catch {
      setEventsList([]);
    }
  }, [id, eventSearch, eventSeverity, eventPage]);

  useEffect(() => {
    loadInvestigationData();
  }, [loadInvestigationData]);

  useEffect(() => {
    if (activeTab === 'events') {
      loadEvents();
    }
  }, [activeTab, loadEvents]);

  const handleVerifyEvidence = async (evidenceId: string) => {
    try {
      setVerifyingEvidenceId(evidenceId);
      const res = await evidenceApi.verify(evidenceId);
      if (res.data?.result === 'MATCH') {
        toast.success(`Integrity MATCH for ${evidenceId.slice(0, 8)}`);
      } else if (res.data?.result === 'MISMATCH') {
        toast.error(`ALERT: SHA-256 hash MISMATCH for ${evidenceId.slice(0, 8)}!`);
      } else {
        toast('Verification executed with status: ' + res.data?.result);
      }
      loadInvestigationData();
    } catch {
      toast.error('Integrity baseline verification failed');
    } finally {
      setVerifyingEvidenceId(null);
    }
  };

  const handleGenerateReport = async (format: 'PDF' | 'CSV' | 'JSON') => {
    if (!id) return;
    try {
      setGeneratingReport(format);
      await investigationsApi.generateReport(id, format.toLowerCase());
      toast.success(`${format} forensic report generated successfully`);
      const reportsRes = await investigationsApi.getReports(id);
      setReportsList(Array.isArray(reportsRes.data) ? reportsRes.data : []);
    } catch {
      toast.error(`Failed to generate ${format} report`);
    } finally {
      setGeneratingReport(null);
    }
  };

  const handleToggleArchive = async () => {
    if (!investigation) return;
    try {
      setCaseActionLoading('archive');
      const nextStatus = investigation.status === 'ARCHIVED' ? 'ACTIVE' : 'ARCHIVED';
      await investigationsApi.update(investigation.id, { status: nextStatus });
      toast.success(nextStatus === 'ARCHIVED' ? 'Case archived' : 'Case restored');
      setInvestigation({ ...investigation, status: nextStatus });
      window.dispatchEvent(new Event('vigilance_investigations_changed'));
    } catch {
      toast.error('Failed to update case status');
    } finally {
      setCaseActionLoading(null);
    }
  };

  const handleDeleteCase = async () => {
    if (!investigation) return;
    try {
      setCaseActionLoading('delete');
      await investigationsApi.delete(investigation.id);
      toast.success('Investigation deleted');
      window.dispatchEvent(new Event('vigilance_investigations_changed'));
      navigate('/investigations');
    } catch {
      toast.error('Failed to delete investigation');
      setCaseActionLoading(null);
    }
  };

  if (loading && !investigation) {
    return <LoadingSpinner label="Loading investigation case file..." />;
  }

  if (!investigation) {
    return (
      <EmptyState
        icon={<AlertTriangle className="w-8 h-8 text-red-400" />}
        title="Investigation Not Found"
        description="The requested investigation could not be retrieved from the server."
        actionLabel="Back to Investigations"
        onAction={() => navigate('/investigations')}
      />
    );
  }

  const totalEvidenceBytes = evidenceList.reduce((sum, file) => sum + (file.file_size || 0), 0);
  const parseSuccessRate = processingSummary && processingSummary.total_records > 0
    ? Math.round((processingSummary.parsed_ok / processingSummary.total_records) * 100)
    : 0;
  const alertRail: Record<string, string> = {
    CRITICAL: 'bg-vig-danger',
    HIGH: 'bg-vig-danger',
    MEDIUM: 'bg-vig-warning',
    LOW: 'bg-vig-warning',
    INFO: 'bg-vig-info',
  };

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow={`Cases / ${investigation.category}`}
        title={investigation.name}
        description="Unified case workspace for evidence, parsed telemetry, detection output, and disclosure packages."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="secondary" loading={caseActionLoading === 'archive'} icon={investigation.status === 'ARCHIVED' ? <ArchiveRestore className="h-3.5 w-3.5" /> : <Archive className="h-3.5 w-3.5" />} onClick={handleToggleArchive}>
              {investigation.status === 'ARCHIVED' ? 'Restore case' : 'Archive case'}
            </Button>
            <Button size="sm" variant="danger" loading={caseActionLoading === 'delete'} icon={<Trash2 className="h-3.5 w-3.5" />} onClick={() => setConfirmDelete(true)}>
              Delete
            </Button>
          </div>
        }
        meta={
          <>
            <Badge variant={investigation.status} size="sm" label={investigation.status} dot />
            <span className="font-mono text-[10px] text-vig-text-muted">Created {formatDate(investigation.created_at, 'MMM d, yyyy')}</span>
            <span className="h-1 w-1 rounded-full bg-vig-border-strong" />
            <span className="max-w-[240px] truncate font-mono text-[9px] text-vig-text-muted" title={investigation.id}>ID {investigation.id}</span>
          </>
        }
      />

      <Tabs
        value={activeTab}
        onChange={(value) => setActiveTab(value as TabType)}
        items={[
          { id: 'overview', label: 'Overview', icon: <FolderOpen className="h-3.5 w-3.5" /> },
          { id: 'evidence', label: 'Evidence', count: evidenceList.length, icon: <Database className="h-3.5 w-3.5" /> },
          { id: 'events', label: 'Events', count: investigation.event_count ?? eventsList.length, icon: <Clock className="h-3.5 w-3.5" /> },
          { id: 'alerts', label: 'Alerts', count: alertsList.length, icon: <AlertTriangle className="h-3.5 w-3.5" /> },
          { id: 'reports', label: 'Reports', count: reportsList.length, icon: <FileText className="h-3.5 w-3.5" /> },
        ]}
      />

      {activeTab === 'overview' && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
            <Stat label="Evidence files" value={evidenceList.length} icon={<Database className="h-4 w-4" />} tone="accent" detail={formatBytes(totalEvidenceBytes)} />
            <Stat label="Parsed events" value={(investigation.event_count ?? 0).toLocaleString()} icon={<Activity className="h-4 w-4" />} tone="info" detail={processingSummary ? `${parseSuccessRate}% parsed cleanly` : 'No ingestion summary'} />
            <Stat label="Detection alerts" value={alertsList.length} icon={<AlertTriangle className="h-4 w-4" />} tone={alertsList.length > 0 ? 'danger' : 'success'} detail={alertsList.length > 0 ? 'Findings to review' : 'No active findings'} />
            <Stat label="Reports ready" value={reportsList.length} icon={<FileText className="h-4 w-4" />} tone="success" detail="Disclosure packages" />
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2" hover={false}>
              <CardHeader
                title="Case scope"
                subtitle="Investigator-authored incident brief and forensic metadata."
                eyebrow="Investigation brief"
                action={<Badge variant="INFO" size="sm" label={investigation.category} />}
              />
              <div className="space-y-3 p-4 pt-3">
                <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-4 text-xs leading-relaxed text-vig-text-secondary">
                  {investigation.description || <span className="italic text-vig-text-muted">No detailed case description recorded.</span>}
                </div>
                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
                  <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
                    <div className="mono-label">Created</div>
                    <div className="mt-1 font-mono text-[10px] text-vig-text-primary">{formatDate(investigation.created_at)}</div>
                  </div>
                  <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
                    <div className="mono-label">Updated</div>
                    <div className="mt-1 font-mono text-[10px] text-vig-text-primary">{formatDate(investigation.updated_at)}</div>
                  </div>
                  <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
                    <div className="mono-label">Threat category</div>
                    <div className="mt-1 font-mono text-[10px] text-vig-info">{investigation.category}</div>
                  </div>
                </div>
              </div>
            </Card>

            <Card hover={false}>
              <CardHeader title="Parsing telemetry" subtitle="Record-level ingestion outcome." eyebrow="Ingestion audit" action={processingSummary ? <Badge variant={parseSuccessRate >= 95 ? 'MATCH' : 'MEDIUM'} size="sm" label={`${parseSuccessRate}%`} /> : undefined} />
              {processingSummary ? (
                <div className="space-y-2 font-mono text-[10px]">
                  <div className="flex items-center justify-between rounded-lg border border-vig-border bg-vig-bg/45 p-2.5">
                    <span className="text-vig-text-muted">Total records</span>
                    <span className="text-vig-text-primary">{processingSummary.total_records.toLocaleString()}</span>
                  </div>
                  <div className="flex items-center justify-between rounded-lg border border-vig-border bg-vig-bg/45 p-2.5">
                    <span className="text-vig-success">Parsed successfully</span>
                    <span className="text-vig-success">{processingSummary.parsed_ok.toLocaleString()}</span>
                  </div>
                  <div className="flex items-center justify-between rounded-lg border border-vig-border bg-vig-bg/45 p-2.5">
                    <span className="text-vig-warning">Partial / missing timestamp</span>
                    <span className="text-vig-warning">{(processingSummary.parsed_partial + processingSummary.missing_timestamps).toLocaleString()}</span>
                  </div>
                  <div className="flex items-center justify-between rounded-lg border border-vig-border bg-vig-bg/45 p-2.5">
                    <span className="text-vig-danger">Parsing failed</span>
                    <span className="text-vig-danger">{processingSummary.parsed_failed.toLocaleString()}</span>
                  </div>
                  <div className="pt-1">
                    <div className="flex items-center justify-between text-[9px] text-vig-text-muted"><span>Clean parse rate</span><span>{parseSuccessRate}%</span></div>
                    <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-vig-surface-alt">
                      <div className="h-full rounded-full bg-vig-success" style={{ width: `${parseSuccessRate}%` }} />
                    </div>
                  </div>
                </div>
              ) : (
                <div className="py-6 text-center text-[10px] text-vig-text-muted">No ingestion jobs logged for this case.</div>
              )}
            </Card>
          </div>

          <Card hover={false}>
            <CardHeader title="Case workflow" subtitle="Move from raw evidence to reviewed findings without leaving the case." eyebrow="Shortcuts" />
            <div className="p-4">
              <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
                {[
                  { label: 'Timeline & triage', detail: 'Review normalized events', icon: <Clock className="h-4 w-4" />, to: `/timeline?investigation_id=${investigation.id}` },
                  { label: 'Integrity verification', detail: 'Recalculate baselines', icon: <ShieldCheck className="h-4 w-4" />, to: `/integrity?investigation_id=${investigation.id}` },
                  { label: 'Incident analysis', detail: 'Inspect chain alerts', icon: <AlertTriangle className="h-4 w-4" />, to: `/analysis?investigation_id=${investigation.id}` },
                  { label: 'Ingest evidence', detail: 'Seal additional artifacts', icon: <Upload className="h-4 w-4" />, to: `/ingestion?investigation_id=${investigation.id}` },
                ].map((link) => (
                  <button key={link.label} type="button" onClick={() => navigate(link.to)} className="group flex items-start gap-3 rounded-xl border border-vig-border bg-vig-bg/40 p-3 text-left transition-colors hover:border-vig-border-strong hover:bg-vig-surface-alt/50">
                    <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-vig-accent/10 text-vig-accent">{link.icon}</span>
                    <span className="min-w-0">
                      <span className="block text-xs font-medium text-vig-text-primary">{link.label}</span>
                      <span className="mt-0.5 block text-[10px] text-vig-text-muted">{link.detail}</span>
                    </span>
                  </button>
                ))}
              </div>
            </div>
          </Card>

          {evidenceList.length === 0 && (
            <Notice tone="info" title="This case has no evidence yet">
              Ingest log artifacts to populate the timeline, run detection, and generate reports.
            </Notice>
          )}
        </div>
      )}

      {activeTab === 'evidence' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="mono-label">Cryptographic baselines</div>
              <div className="mt-1 text-sm font-medium text-vig-text-primary">{evidenceList.length} evidence artifact(s)</div>
            </div>
            <Button size="sm" icon={<Upload className="h-3.5 w-3.5" />} onClick={() => navigate(`/ingestion?investigation_id=${investigation.id}`)}>Ingest more evidence</Button>
          </div>

          {evidenceList.length === 0 ? (
            <EmptyState icon={<Database className="h-6 w-6" />} title="No evidence files bound to case" description="Ingest syslog, CSV, JSON or Windows Event artifacts into this case." actionLabel="Ingest log evidence" onAction={() => navigate(`/ingestion?investigation_id=${investigation.id}`)} />
          ) : (
            <div className="space-y-3">
              {evidenceList.map((ev) => (
                <Card key={ev.id} hover={false}>
                  <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
                    <div className="flex min-w-0 items-start gap-3">
                      <span className="grid h-9 w-9 shrink-0 place-items-center rounded-lg border border-vig-info/25 bg-vig-info/10 text-vig-info"><HardDrive className="h-4 w-4" /></span>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <h4 className="max-w-full truncate text-sm font-medium text-vig-text-primary">{ev.original_filename}</h4>
                          <Badge variant="INFO" size="sm" label={ev.file_format || 'LOG'} />
                          <Badge variant={ev.processing_status} size="sm" label={ev.processing_status} />
                        </div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-vig-text-muted">
                          <span>{formatBytes(ev.file_size)}</span>
                          <span className="h-1 w-1 rounded-full bg-vig-border-strong" />
                          <span>{ev.source_system}</span>
                          <span className="h-1 w-1 rounded-full bg-vig-border-strong" />
                          <span>{ev.source_category}</span>
                          <span className="h-1 w-1 rounded-full bg-vig-border-strong" />
                          <span>Uploaded {formatDate(ev.upload_timestamp, 'MMM d, HH:mm')}</span>
                        </div>
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <Button size="sm" variant="outline" loading={verifyingEvidenceId === ev.id} icon={<ShieldCheck className="h-3.5 w-3.5 text-vig-success" />} onClick={() => handleVerifyEvidence(ev.id)}>Verify</Button>
                      <a href={evidenceApi.download(ev.id)} target="_blank" rel="noopener noreferrer" className="inline-flex h-8 items-center justify-center gap-1.5 rounded-lg border border-vig-border bg-vig-surface-alt px-3 font-mono text-[10px] font-medium text-vig-text-secondary transition-colors hover:border-vig-border-strong hover:text-vig-text-primary">
                        <Download className="h-3.5 w-3.5" />
                        Download
                      </a>
                    </div>
                  </div>

                  <div className="mt-3 flex flex-col gap-2 rounded-lg border border-vig-border bg-vig-bg/45 p-2.5 sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="mono-label shrink-0">SHA-256</span>
                      <HashDisplay hash={ev.sha256_hash} truncate />
                    </div>
                    <span className="font-mono text-[9px] text-vig-text-muted">Baseline sealed at intake</span>
                  </div>
                </Card>
              ))}
            </div>
          )}
        </div>
      )}

      {activeTab === 'events' && (
        <div className="space-y-4">
          <Card hover={false}>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="md:col-span-2">
                <Input id="event-search" label="Search events" icon={<Search className="h-4 w-4" />} placeholder="Filter by IP, username, description, or event type…" value={eventSearch} onChange={(e) => { setEventSearch(e.target.value); setEventPage(1); }} />
              </div>
              <Select label="Severity" value={eventSeverity} onChange={(e) => { setEventSeverity(e.target.value); setEventPage(1); }}>
                <option value="ALL">All severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="INFO">INFO</option>
              </Select>
            </div>
          </Card>

          {eventsList.length === 0 ? (
            <EmptyState icon={<Clock className="h-6 w-6" />} title="No events matching criteria" description="Either no log files have been parsed or no events match the current filter query." actionLabel="View all timeline" onAction={() => navigate(`/timeline?investigation_id=${investigation.id}`)} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Timestamp (UTC / source)</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>Category / type</TableHead>
                  <TableHead>Source IP</TableHead>
                  <TableHead>User</TableHead>
                  <TableHead>Description</TableHead>
                  <TableHead className="text-right">Raw</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {eventsList.map((evt) => (
                  <TableRow key={evt.id}>
                    <TableCell className="whitespace-nowrap font-mono text-[10px] text-vig-info">
                      {formatDate(evt.normalized_timestamp || evt.original_timestamp)}
                      {!evt.normalized_timestamp && evt.original_timestamp && <span className="ml-1 text-[9px] text-vig-warning" title="Original timestamp; no timezone information was available">SRC</span>}
                    </TableCell>
                    <TableCell><Badge variant={evt.severity} size="sm" label={evt.severity} /></TableCell>
                    <TableCell><span className="font-mono text-[10px] text-vig-text-secondary">{evt.event_category}</span></TableCell>
                    <TableCell className="font-mono text-[10px] text-vig-text-secondary">{evt.source_ip || '—'}</TableCell>
                    <TableCell className="font-mono text-[10px] text-vig-text-secondary">{evt.username || '—'}</TableCell>
                    <TableCell className="max-w-sm text-[11px] text-vig-text-secondary">
                      <div className="truncate">{evt.description}</div>
                      <div className="mt-1 font-mono text-[9px] text-vig-text-muted">{evt.detection_outcome || 'Normal'} · conf {((evt.ai_confidence ?? 0) * 100).toFixed(0)}% · anom {((evt.anomaly_score ?? 0) * 100).toFixed(0)}%</div>
                      {((evt.tags?.length ?? 0) > 0 || (evt.annotation_count ?? 0) > 0) && (
                        <div className="mt-1 flex flex-wrap items-center gap-1">
                          {evt.tags?.map((tag) => <span key={`${evt.id}-${tag}`} className="inline-flex items-center gap-0.5 rounded border border-vig-info/25 bg-vig-info/10 px-1.5 py-0.5 font-mono text-[9px] text-vig-info"><Tag className="h-2.5 w-2.5" />{tag}</span>)}
                          {(evt.annotation_count ?? 0) > 0 && <span className="inline-flex items-center gap-0.5 font-mono text-[9px] text-vig-warning"><MessageSquare className="h-2.5 w-2.5" />{evt.annotation_count}</span>}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <Button variant="ghost" size="sm" icon={<Code className="h-3.5 w-3.5" />} onClick={() => setSelectedRawEvent(evt)}>Raw</Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}

          {totalEvents > 50 && (
            <div className="flex flex-col gap-2 px-1 font-mono text-[10px] text-vig-text-muted sm:flex-row sm:items-center sm:justify-between">
              <span>Showing up to 50 of {totalEvents.toLocaleString()} recorded events</span>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="secondary" disabled={eventPage <= 1} onClick={() => setEventPage((p) => Math.max(1, p - 1))}>Previous</Button>
                <span>Page {eventPage} / {eventTotalPages}</span>
                <Button size="sm" variant="secondary" disabled={eventPage >= eventTotalPages} onClick={() => setEventPage((p) => p + 1)}>Next</Button>
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'alerts' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="mono-label">Detection output</div>
              <div className="mt-1 text-sm font-medium text-vig-text-primary">{alertsList.length} detection alert(s)</div>
            </div>
            <Badge
              variant="INFO"
              size="sm"
              label={
                alertsList.length === 0
                  ? 'No alerts'
                  : alertsList.every((alert) => alert.alert_type?.startsWith('RULE_'))
                    ? 'Rule-based'
                    : alertsList.every((alert) => !alert.alert_type?.startsWith('RULE_'))
                      ? 'Model-generated'
                      : 'Rule + model'
              }
            />
          </div>

          {alertsList.length === 0 ? (
            <EmptyState icon={<AlertTriangle className="h-6 w-6" />} title="No alerts detected" description="The trained detection model scores every ingested artifact automatically. Add more evidence to expand detection coverage." />
          ) : (
            <div className="space-y-3">
              {alertsList.map((alert) => (
                <div key={alert.id} className="relative overflow-hidden rounded-xl border border-vig-border bg-vig-surface/75 p-4 pl-5">
                  <span className={`absolute inset-y-0 left-0 w-1 ${alertRail[alert.severity] || 'bg-vig-border-strong'}`} />
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                    <div className="flex min-w-0 items-start gap-3">
                      <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-vig-danger/25 bg-vig-danger/10 text-vig-danger"><AlertTriangle className="h-4 w-4" /></span>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <h4 className="text-sm font-medium text-vig-text-primary">{alert.detector_name}</h4>
                          <Badge variant={alert.severity} size="sm" label={alert.severity} />
                          <Badge variant="DEFAULT" size="sm" label={alert.alert_type} />
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed text-vig-text-secondary">{alert.explanation}</p>
                      </div>
                    </div>
                    <span className="shrink-0 font-mono text-[9px] text-vig-text-muted">{formatDate(alert.created_at)}</span>
                  </div>

                  <div className="mt-3 grid gap-2 rounded-lg border border-vig-border bg-vig-bg/45 p-2.5 font-mono text-[10px] sm:grid-cols-3">
                    <div className="min-w-0">
                      <div className="mono-label">Affected IPs</div>
                      <div className="mt-0.5 break-words text-vig-info">{alert.ip_addresses?.length ? alert.ip_addresses.join(', ') : 'None'}</div>
                    </div>
                    <div className="min-w-0">
                      <div className="mono-label">Accounts</div>
                      <div className="mt-0.5 break-words text-vig-success">{alert.usernames?.length ? alert.usernames.join(', ') : 'None'}</div>
                    </div>
                    <div>
                      <div className="mono-label">Supporting events</div>
                      <div className="mt-0.5 text-vig-warning">{alert.event_count ?? alert.event_ids?.length ?? 0}</div>
                    </div>
                    <div>
                      <div className="mono-label">Sources</div>
                      <div className="mt-0.5 text-vig-info">{alert.source_count ?? 0}</div>
                    </div>
                    <div>
                      <div className="mono-label">Duration</div>
                      <div className="mt-0.5 text-vig-success">{alert.duration_seconds != null ? `${Math.round(alert.duration_seconds)}s` : 'N/A'}</div>
                    </div>
                    <div>
                      <div className="mono-label">Evidence</div>
                      <div className="mt-0.5 text-vig-warning">{alert.evidence_quality ?? 'N/A'}{alert.confidence != null ? ` · ${Math.round(alert.confidence * 100)}%` : ''}</div>
                    </div>
                  </div>
                  {alert.severity_explanation && (
                    <p className="mt-2 text-[10px] leading-relaxed text-vig-text-muted">{alert.severity_explanation}</p>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {activeTab === 'reports' && (
        <div className="space-y-4">
          <Card hover={false}>
            <CardHeader title="Generate forensic report" subtitle="Export cryptographically verifiable incident and chain-of-custody packages." eyebrow="Report compiler" />
            <div className="grid gap-2.5 md:grid-cols-3">
              {[
                { format: 'PDF' as const, title: 'Executive PDF', detail: 'Chronology, findings, and custody summary.', icon: <FileText className="h-4 w-4" />, tone: 'border-vig-danger/25 bg-vig-danger/10 text-vig-danger', variant: 'primary' as const },
                { format: 'CSV' as const, title: 'Normalized CSV', detail: 'Tabular events for independent review.', icon: <FileSpreadsheet className="h-4 w-4" />, tone: 'border-vig-success/25 bg-vig-success/10 text-vig-success', variant: 'secondary' as const },
                { format: 'JSON' as const, title: 'Structured JSON', detail: 'Hashes, alerts, and evidence metadata.', icon: <FileCode className="h-4 w-4" />, tone: 'border-vig-info/25 bg-vig-info/10 text-vig-info', variant: 'outline' as const },
              ].map((item) => (
                <div key={item.format} className="rounded-xl border border-vig-border bg-vig-bg/35 p-3.5">
                  <span className={`grid h-8 w-8 place-items-center rounded-lg border ${item.tone}`}>{item.icon}</span>
                  <div className="mt-2.5 text-xs font-medium text-vig-text-primary">{item.title}</div>
                  <p className="mt-1 text-[10px] leading-relaxed text-vig-text-muted">{item.detail}</p>
                  <Button className="mt-3 w-full" size="sm" variant={item.variant} loading={generatingReport === item.format} onClick={() => handleGenerateReport(item.format)}>Generate {item.format}</Button>
                </div>
              ))}
            </div>
          </Card>

          <Card className="p-0" hover={false}>
            <div className="p-4">
              <CardHeader className="border-0 p-0" title="Generated report archive" subtitle="Packages remain downloadable for this case." eyebrow={`${reportsList.length} artifact(s)`} />
            </div>
            {reportsList.length === 0 ? (
              <div className="px-4 pb-4">
                <div className="grid h-20 place-items-center rounded-xl border border-dashed border-vig-border bg-vig-bg/35 text-center font-mono text-[10px] text-vig-text-muted">No reports generated yet. Compile a package above.</div>
              </div>
            ) : (
              <Table className="border-0">
                <TableHeader>
                  <TableRow>
                    <TableHead>Report artifact</TableHead>
                    <TableHead>Format</TableHead>
                    <TableHead>Size</TableHead>
                    <TableHead>Generated</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {reportsList.map((rep, idx) => (
                    <TableRow key={rep.id || idx}>
                      <TableCell className="font-mono text-[10px] text-vig-text-primary">{rep.filename}</TableCell>
                      <TableCell><Badge variant="INFO" size="sm" label={rep.format} /></TableCell>
                      <TableCell className="font-mono text-[10px] text-vig-text-muted">{rep.file_size ? formatBytes(rep.file_size) : '—'}</TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-[9px] text-vig-text-muted">{formatDate(rep.generated_at)}</TableCell>
                      <TableCell>
                        <div className="flex justify-end">
                          <a href={rep.download_url ? `${getBackendRootUrl()}${rep.download_url}` : '#'} download={rep.filename} className="grid h-8 w-8 place-items-center rounded-lg border border-vig-border text-vig-text-muted transition-colors hover:border-vig-border-strong hover:text-vig-text-primary" title="Download report"><Download className="h-3.5 w-3.5" /></a>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </Card>
        </div>
      )}

      <Modal
        isOpen={!!selectedRawEvent}
        onClose={() => setSelectedRawEvent(null)}
        title="Forensic raw event record"
        description={selectedRawEvent ? `${selectedRawEvent.event_type} · ${formatDate(selectedRawEvent.normalized_timestamp || selectedRawEvent.original_timestamp)}` : undefined}
        maxWidth="2xl"
        footer={<div className="flex justify-end"><Button variant="secondary" size="sm" onClick={() => setSelectedRawEvent(null)}>Close</Button></div>}
      >
        {selectedRawEvent && (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-2.5 font-mono text-[10px]">
              <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-2.5">
                <div className="mono-label">Event type</div>
                <div className="mt-0.5 text-vig-info">{selectedRawEvent.event_type}</div>
              </div>
              <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-2.5">
                <div className="mono-label">Timestamp status</div>
                <div className="mt-0.5 text-vig-success">{selectedRawEvent.timestamp_status}</div>
              </div>
            </div>

            <div>
              <div className="mono-label mb-1.5">Raw log payload</div>
              <pre className="overflow-x-auto whitespace-pre-wrap rounded-lg border border-vig-border bg-vig-bg p-3 font-mono text-[10px] leading-relaxed text-vig-text-secondary select-all">{selectedRawEvent.raw_record}</pre>
            </div>

            {selectedRawEvent.extra_fields && Object.keys(selectedRawEvent.extra_fields).length > 0 && (
              <div>
                <div className="mono-label mb-1.5">Extracted dynamic metadata</div>
                <pre className="overflow-x-auto rounded-lg border border-vig-border bg-vig-bg p-3 font-mono text-[10px] leading-relaxed text-vig-text-muted">{JSON.stringify(selectedRawEvent.extra_fields, null, 2)}</pre>
              </div>
            )}
          </div>
        )}
      </Modal>

      <Modal
        isOpen={confirmDelete}
        onClose={() => !caseActionLoading && setConfirmDelete(false)}
        title="Delete investigation case"
        description="This permanently removes the case and every artifact bound to it."
        footer={
          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={() => setConfirmDelete(false)} disabled={caseActionLoading === 'delete'}>Cancel</Button>
            <Button type="button" variant="danger" size="sm" loading={caseActionLoading === 'delete'} onClick={handleDeleteCase}>Delete permanently</Button>
          </div>
        }
      >
        <div className="space-y-3">
          <p className="text-xs leading-relaxed text-vig-text-secondary">
            Permanently delete <strong className="font-mono text-vig-text-primary">{investigation.name}</strong> and all associated evidence, events, alerts, triage records, and reports?
          </p>
          <Notice tone="danger" title="This cannot be undone">
            Cryptographic baselines and chain records for this case will be purged.
          </Notice>
        </div>
      </Modal>
    </div>
  );
};

export default InvestigationDetail;

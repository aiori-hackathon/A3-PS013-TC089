import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Database,
  Edit,
  FileClock,
  Pause,
  Play,
  Plus,
  Radio,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { useInvestigations } from '../hooks/useInvestigations';
import { liveApi } from '../services/api';
import type { LiveSource, LiveWorkerStatus } from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Select } from '../components/ui/Select';
import { Badge } from '../components/ui/Badge';
import { Modal } from '../components/ui/Modal';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';
import { EmptyState } from '../components/ui/EmptyState';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/ui/Table';
import { formatDate } from '../utils/formatters';

const LiveFeedPage: React.FC = () => {
  const { activeInvestigation, activeInvestigationId, loading: loadingInvestigations } = useInvestigations();
  const [sources, setSources] = useState<LiveSource[]>([]);
  const [worker, setWorker] = useState<LiveWorkerStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [sourceToDelete, setSourceToDelete] = useState<LiveSource | null>(null);
  const [editSource, setEditSource] = useState<LiveSource | null>(null);
  const [editTimezone, setEditTimezone] = useState('');
  const [editYear, setEditYear] = useState('');
  const [editSkew, setEditSkew] = useState('');

  const [name, setName] = useState('');
  const [sourcePath, setSourcePath] = useState('');
  const [mode, setMode] = useState<'TAIL' | 'REPLAY' | 'PUSH'>('TAIL');
  const [formatHint, setFormatHint] = useState('');
  const [pollSeconds, setPollSeconds] = useState('2');
  const [batchLines, setBatchLines] = useState('12');

  const load = useCallback(async () => {
    if (!activeInvestigationId) {
      setSources([]);
      setLoading(false);
      return;
    }
    try {
      const [sourceRes, workerRes] = await Promise.all([
        liveApi.list(activeInvestigationId),
        liveApi.status(),
      ]);
      setSources(Array.isArray(sourceRes.data) ? sourceRes.data : []);
      setWorker(workerRes.data);
    } catch {
      toast.error('Failed to load live sources');
    } finally {
      setLoading(false);
    }
  }, [activeInvestigationId]);

  useEffect(() => {
    load();
    const interval = window.setInterval(load, 3000);
    return () => window.clearInterval(interval);
  }, [load]);

  const handleCreate = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!activeInvestigationId) {
      toast.error('Select an investigation first');
      return;
    }
    setBusy('create');
    try {
      await liveApi.create({
        investigation_id: activeInvestigationId,
        name: name.trim(),
        source_path: sourcePath.trim(),
        mode,
        format_hint: formatHint.trim() || undefined,
        poll_seconds: Number(pollSeconds),
        batch_lines: Number(batchLines),
        auto_start: true,
      });
      setName('');
      setSourcePath('');
      setFormatHint('');
      toast.success('Live source registered and sealed ingestion started');
      await load();
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      toast.error(detail || 'Failed to register live source');
    } finally {
      setBusy(null);
    }
  };

  const handleAction = async (id: string, action: 'start' | 'pause' | 'delete') => {
    setBusy(`${id}:${action}`);
    try {
      if (action === 'start') await liveApi.start(id);
      if (action === 'pause') await liveApi.pause(id);
      if (action === 'delete') await liveApi.delete(id);
      if (action === 'delete') setSourceToDelete(null);
      await load();
    } catch {
      toast.error(`Failed to ${action} live source`);
    } finally {
      setBusy(null);
    }
  };

  const openEditMetadata = (source: LiveSource) => {
    setEditSource(source);
    setEditTimezone(source.timezone_hint ?? '');
    setEditYear(String(source.reference_year ?? ''));
    setEditSkew(String(source.clock_skew_seconds ?? 0));
  };

  const handleSaveMetadata = async () => {
    if (!editSource) return;
    if (!editTimezone.trim() || !editYear.trim()) {
      toast.error('Timezone and reference year are required');
      return;
    }
    setBusy(`${editSource.id}:metadata`);
    try {
      await liveApi.updateMetadata(editSource.id, {
        timezone_hint: editTimezone.trim(),
        reference_year: Number(editYear),
        clock_skew_seconds: Number(editSkew || 0),
      });
      setEditSource(null);
      await load();
    } catch {
      toast.error('Failed to update time metadata');
    } finally {
      setBusy(null);
    }
  };

  const activeSources = sources.filter((source) => source.status === 'ACTIVE').length;
  const sealedBatches = sources.reduce((sum, source) => sum + source.batches_sealed, 0);
  const ingestedEvents = sources.reduce((sum, source) => sum + source.events_ingested, 0);

  return (
    <div className="space-y-6 flex-1">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between border-b border-[#1e293b] pb-5">
        <div>
          <p className="text-xs uppercase tracking-[0.24em] text-slate-500 mb-2">Collection / Streaming custody</p>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Live sources</h1>
          <p className="text-slate-400 mt-1 text-sm max-w-3xl">Tail or replay log files, seal each batch as immutable evidence, and feed the detection pipeline without breaking chain of custody.</p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Badge variant={worker?.running ? 'MATCH' : 'PENDING'} size="sm" label={worker?.running ? 'Worker online' : 'Worker offline'} />
            <span className="font-mono text-[10px] text-slate-500">Polling every 3s</span>
            {activeInvestigation && <span className="max-w-[280px] truncate font-mono text-[10px] text-slate-500">· {activeInvestigation.name}</span>}
          </div>
        </div>
        <Button variant="secondary" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={load}>Refresh</Button>
      </div>

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <Card><div className="text-xs text-slate-400 flex items-center gap-2"><Activity className="h-4 w-4" />Worker</div><div className="mt-2 text-2xl font-mono text-slate-100">{worker?.running ? 'Online' : 'Offline'}</div><div className="mt-1 text-[11px] text-slate-500">{worker ? `${worker.poll_seconds}s base poll` : 'Status unavailable'}</div></Card>
        <Card><div className="text-xs text-slate-400 flex items-center gap-2"><Radio className="h-4 w-4" />Active feeds</div><div className="mt-2 text-2xl font-mono text-slate-100">{activeSources}</div><div className="mt-1 text-[11px] text-slate-500">{sources.length} registered source(s)</div></Card>
        <Card><div className="text-xs text-slate-400 flex items-center gap-2"><ShieldCheck className="h-4 w-4" />Sealed batches</div><div className="mt-2 text-2xl font-mono text-slate-100">{sealedBatches.toLocaleString()}</div><div className="mt-1 text-[11px] text-slate-500">Immutable evidence batches</div></Card>
        <Card><div className="text-xs text-slate-400 flex items-center gap-2"><Database className="h-4 w-4" />Events ingested</div><div className="mt-2 text-2xl font-mono text-slate-100">{ingestedEvents.toLocaleString()}</div><div className="mt-1 text-[11px] text-slate-500">Normalized by the worker</div></Card>
      </div>

      {!activeInvestigationId && !loadingInvestigations && (
        <div className="rounded-lg border border-amber-800/60 bg-amber-950/30 p-3 text-sm text-amber-200">
          <strong className="block text-amber-100 mb-1">No active investigation</strong>
          Select a case from the top bar before registering a live source. Streamed batches must be bound to a case.
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.4fr)_minmax(300px,0.6fr)]">
        <Card>
          <CardHeader title="Register live source" subtitle="Paths are constrained to the worker's configured source root." />
          <form onSubmit={handleCreate} className="grid grid-cols-1 gap-3 pt-2 sm:grid-cols-2 xl:grid-cols-3">
            <Input label="Display name" value={name} onChange={(e) => setName(e.target.value)} placeholder="auth-feed-01" required />
            <Input label="Source path" value={sourcePath} onChange={(e) => setSourcePath(e.target.value)} placeholder="auth.log" required />
            <Select label="Mode" value={mode} onChange={(e) => setMode(e.target.value as 'TAIL' | 'REPLAY' | 'PUSH')}>
              <option value="TAIL">TAIL — new lines</option>
              <option value="REPLAY">REPLAY — full file</option>
              <option value="PUSH">PUSH — API-pushed records</option>
            </Select>
            <Input label="Format hint" value={formatHint} onChange={(e) => setFormatHint(e.target.value)} placeholder="auto-detect" />
            <Input label="Poll seconds" type="number" min={0.5} step={0.5} value={pollSeconds} onChange={(e) => setPollSeconds(e.target.value)} />
            <Input label="Batch lines" type="number" min={1} max={500} value={batchLines} onChange={(e) => setBatchLines(e.target.value)} />
            <div className="flex items-end sm:col-span-2 xl:col-span-3">
              <Button type="submit" loading={busy === 'create'} disabled={!activeInvestigationId} icon={<Plus className="h-3.5 w-3.5" />} className="w-full sm:w-auto">Register & start source</Button>
            </div>
          </form>
        </Card>

        <Card>
          <CardHeader title="Custody guardrails" subtitle="Worker policy" />
          <div className="space-y-3 pt-1">
            <div className="flex gap-2.5">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              <p className="text-[11px] leading-relaxed text-slate-400">Each batch is hashed and sealed before parsing. Only derived events enter the case timeline.</p>
            </div>
            <div className="flex gap-2.5">
              <FileClock className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
              <p className="text-[11px] leading-relaxed text-slate-400">TAIL follows new append-only lines. REPLAY reprocesses the full source from the beginning.</p>
            </div>
            {worker && (
              <div className="rounded-lg border border-[#1e293b] bg-[#0d1117]/60 p-2.5">
                <div className="text-[10px] uppercase tracking-wider text-slate-500">Allowed root</div>
                <div className="mt-1 break-all font-mono text-[10px] text-slate-400">{worker.source_root}</div>
              </div>
            )}
          </div>
        </Card>
      </div>

      <Card className="p-0 overflow-hidden">
        <div className="flex flex-col gap-3 border-b border-[#1e293b] p-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <p className="text-[10px] uppercase tracking-wider text-slate-500">Streaming sources</p>
            <h2 className="mt-1 flex items-center gap-2 text-sm font-semibold text-slate-100"><Radio className="h-4 w-4 text-sky-400" />Active feeds</h2>
            <p className="mt-1 text-[11px] text-slate-500">Sealed batches become evidence before analysis.</p>
          </div>
          <Badge variant={worker?.running ? 'MATCH' : 'PENDING'} size="sm" label={`${activeSources} active`} />
        </div>

        {loading || loadingInvestigations ? (
          <div className="flex justify-center py-10"><LoadingSpinner label="Loading live feeds…" /></div>
        ) : sources.length === 0 ? (
          <div className="p-4">
            <EmptyState
              icon={<Radio className="h-6 w-6" />}
              title="No live sources"
              description="Register a log file above to stream or replay it into the active investigation."
            />
          </div>
        ) : (
          <Table className="border-0">
            <TableHeader>
              <TableRow>
                <TableHead>Source</TableHead>
                <TableHead>Mode</TableHead>
                <TableHead>Time metadata</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Sealed</TableHead>
                <TableHead>Events</TableHead>
                <TableHead>Updated</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sources.map((source) => (
                <TableRow key={source.id}>
                  <TableCell>
                    <div className="min-w-[180px]">
                      <div className="text-xs font-medium text-vig-text-primary">{source.name}</div>
                      <div className="mt-0.5 max-w-[280px] truncate font-mono text-[9px] text-vig-text-muted">{source.source_path}</div>
                      {source.last_error && <div className="mt-1 max-w-[300px] truncate font-mono text-[9px] text-vig-danger">{source.last_error}</div>}
                    </div>
                  </TableCell>
                  <TableCell><Badge label={source.mode} size="sm" /></TableCell>
                  <TableCell className="whitespace-nowrap font-mono text-[9px] text-vig-text-muted">
                    {source.timezone_hint ?? '—'} · {source.reference_year ?? '—'} · {source.clock_skew_seconds ?? 0}s
                  </TableCell>
                  <TableCell><Badge variant={source.status === 'ACTIVE' ? 'ACTIVE' : source.status === 'ERROR' ? 'MISMATCH' : 'PENDING'} label={source.status} size="sm" /></TableCell>
                  <TableCell className="font-mono text-[10px] text-vig-text-secondary">{source.batches_sealed.toLocaleString()}</TableCell>
                  <TableCell className="font-mono text-[10px] text-vig-text-secondary">{source.events_ingested.toLocaleString()}</TableCell>
                  <TableCell className="whitespace-nowrap font-mono text-[9px] text-vig-text-muted">{source.last_seen_at ? formatDate(source.last_seen_at, 'yyyy-MM-dd HH:mm') : '—'}</TableCell>
                  <TableCell>
                    <div className="flex items-center justify-end gap-1.5">
                      {source.status === 'ACTIVE' ? (
                        <Button size="sm" variant="outline" loading={busy === `${source.id}:pause`} icon={<Pause className="h-3.5 w-3.5" />} onClick={() => handleAction(source.id, 'pause')}>Pause</Button>
                      ) : (
                        <Button size="sm" variant="outline" loading={busy === `${source.id}:start`} icon={<Play className="h-3.5 w-3.5" />} onClick={() => handleAction(source.id, 'start')}>Start</Button>
                      )}
                      <Button size="sm" variant="ghost" loading={busy === `${source.id}:metadata`} icon={<Edit className="h-3.5 w-3.5" />} onClick={() => openEditMetadata(source)} aria-label="Edit time metadata" />
                      <Button size="sm" variant="ghost" loading={busy === `${source.id}:delete`} icon={<Trash2 className="h-3.5 w-3.5 text-vig-danger" />} onClick={() => setSourceToDelete(source)} aria-label={`Delete ${source.name}`} />
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Card>

      <Modal isOpen={Boolean(sourceToDelete)} onClose={() => !busy && setSourceToDelete(null)} title="Delete live source" maxWidth="md">
        <div className="space-y-4">
          <p className="text-sm text-slate-400">Stop and remove <strong className="font-mono text-slate-100">{sourceToDelete?.name}</strong>?</p>
          <div className="rounded-lg border border-amber-800/60 bg-amber-950/30 p-3 text-sm text-amber-200">
            <strong className="block text-amber-100 mb-1">Already sealed evidence is retained</strong>
            Removing a feed stops future collection. Existing sealed batches and parsed events remain in the case.
          </div>
          <div className="flex justify-end gap-2 border-t border-[#1e293b] pt-3">
            <Button variant="secondary" onClick={() => setSourceToDelete(null)} disabled={Boolean(busy)}>Cancel</Button>
            <Button variant="danger" loading={Boolean(sourceToDelete && busy === `${sourceToDelete.id}:delete`)} onClick={() => sourceToDelete && handleAction(sourceToDelete.id, 'delete')}>Delete source</Button>
          </div>
        </div>
      </Modal>

      <Modal isOpen={Boolean(editSource)} onClose={() => !busy && setEditSource(null)} title="Edit time metadata" maxWidth="sm">
        <form onSubmit={(event) => { event.preventDefault(); handleSaveMetadata(); }} className="space-y-3">
          <Input label="Timezone hint" value={editTimezone} onChange={(event) => setEditTimezone(event.target.value)} placeholder="UTC" required />
          <Input label="Reference year" type="number" min="1970" max="9999" value={editYear} onChange={(event) => setEditYear(event.target.value)} required />
          <Input label="Clock skew seconds" type="number" min="-86400" max="86400" value={editSkew} onChange={(event) => setEditSkew(event.target.value)} required />
          <div className="flex justify-end gap-2 border-t border-[#1e293b] pt-3">
            <Button variant="secondary" onClick={() => setEditSource(null)} disabled={Boolean(busy)}>Cancel</Button>
            <Button type="submit" loading={busy === `${editSource?.id}:metadata`} disabled={!editSource}>Save metadata</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};

export default LiveFeedPage;

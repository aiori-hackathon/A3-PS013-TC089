import React, { useCallback, useEffect, useState } from 'react';
import { Radio, Play, Pause, Trash2, Plus, RefreshCw, ShieldCheck } from 'lucide-react';
import toast from 'react-hot-toast';
import { useInvestigations } from '../hooks/useInvestigations';
import { liveApi } from '../services/api';
import type { LiveSource, LiveWorkerStatus } from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Select } from '../components/ui/Select';
import { Badge } from '../components/ui/Badge';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';
import { EmptyState } from '../components/ui/EmptyState';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/ui/Table';
import { formatDate } from '../utils/formatters';

const LiveFeedPage: React.FC = () => {
  const { activeInvestigationId, loading: loadingInvestigations } = useInvestigations();
  const [sources, setSources] = useState<LiveSource[]>([]);
  const [worker, setWorker] = useState<LiveWorkerStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [sourcePath, setSourcePath] = useState('');
  const [mode, setMode] = useState<'TAIL' | 'REPLAY'>('TAIL');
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
      await load();
    } catch {
      toast.error(`Failed to ${action} live source`);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-[#1e293b]">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center gap-2">
            <Radio className="w-5 h-5 text-sky-400" />
            LIVE MULTI-SOURCE FEED
          </h1>
          <p className="text-xs text-slate-400 mt-0.5 font-mono">
            TAIL OR REPLAY FILES · SEAL EACH BATCH · INGEST WITHOUT BREAKING CHAIN OF CUSTODY
          </p>
        </div>
        {worker && (
          <div className="flex items-center gap-2">
            <Badge
              variant={worker.running ? 'MATCH' : 'PENDING'}
              label={worker.running ? 'WORKER ONLINE' : 'WORKER OFFLINE'}
              size="sm"
            />
            <Badge label={`${worker.active_sources} ACTIVE`} size="sm" />
          </div>
        )}
      </div>

      <Card>
        <CardHeader title="Register Live Source" subtitle="Paths are restricted to the configured source root" />
        <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <Input
            label="Display Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="auth-feed-01"
            required
          />
          <Input
            label="Source Path"
            value={sourcePath}
            onChange={(e) => setSourcePath(e.target.value)}
            placeholder="auth.log"
            required
          />
          <Select label="Mode" value={mode} onChange={(e) => setMode(e.target.value as 'TAIL' | 'REPLAY')}>
            <option value="TAIL">TAIL (new lines)</option>
            <option value="REPLAY">REPLAY (full file)</option>
          </Select>
          <Input
            label="Format Hint"
            value={formatHint}
            onChange={(e) => setFormatHint(e.target.value)}
            placeholder="auto-detect"
          />
          <Input
            label="Poll Seconds"
            type="number"
            min={0.5}
            step={0.5}
            value={pollSeconds}
            onChange={(e) => setPollSeconds(e.target.value)}
          />
          <Input
            label="Batch Lines"
            type="number"
            min={1}
            max={500}
            value={batchLines}
            onChange={(e) => setBatchLines(e.target.value)}
          />
          <div className="md:col-span-2 flex items-end">
            <Button
              type="submit"
              variant="primary"
              loading={busy === 'create'}
              icon={<Plus className="w-3.5 h-3.5" />}
              className="w-full"
            >
              Add Live Source
            </Button>
          </div>
        </form>
        {worker && (
          <div className="mt-4 flex items-center gap-2 text-xs font-mono text-slate-500">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
            ALLOWED ROOT: {worker.source_root}
          </div>
        )}
      </Card>

      <Card>
        <CardHeader
          title="Active Feeds"
          subtitle="Sealed batches are written as immutable evidence before analysis"
          action={
            <Button size="sm" variant="outline" icon={<RefreshCw className="w-3.5 h-3.5" />} onClick={load}>
              Refresh
            </Button>
          }
        />
        {loading || loadingInvestigations ? (
          <div className="flex justify-center py-10"><LoadingSpinner label="Loading live feeds" /></div>
        ) : sources.length === 0 ? (
          <EmptyState
            title="No live sources"
            description="Register a log file above to stream or replay it into the active investigation."
          />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>SOURCE</TableHead>
                <TableHead>MODE</TableHead>
                <TableHead>STATUS</TableHead>
                <TableHead>SEALED</TableHead>
                <TableHead>EVENTS</TableHead>
                <TableHead>UPDATED</TableHead>
                <TableHead>ACTIONS</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sources.map((source) => (
                <TableRow key={source.id}>
                  <TableCell>
                    <div className="font-medium text-slate-200">{source.name}</div>
                    <div className="text-xs font-mono text-slate-500 truncate max-w-xs">{source.source_path}</div>
                    {source.last_error && (
                      <div className="text-xs text-red-400 mt-1 truncate max-w-xs">{source.last_error}</div>
                    )}
                  </TableCell>
                  <TableCell><Badge label={source.mode} size="sm" /></TableCell>
                  <TableCell>
                    <Badge
                      variant={source.status === 'ACTIVE' ? 'ACTIVE' : source.status === 'ERROR' ? 'MISMATCH' : 'PENDING'}
                      label={source.status}
                      size="sm"
                    />
                  </TableCell>
                  <TableCell className="font-mono text-slate-300">{source.batches_sealed}</TableCell>
                  <TableCell className="font-mono text-slate-300">{source.events_ingested}</TableCell>
                  <TableCell className="font-mono text-slate-400 text-xs">
                    {source.last_seen_at ? formatDate(source.last_seen_at) : '—'}
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center gap-1">
                      {source.status === 'ACTIVE' ? (
                        <Button
                          size="sm"
                          variant="outline"
                          loading={busy === `${source.id}:pause`}
                          icon={<Pause className="w-3.5 h-3.5" />}
                          onClick={() => handleAction(source.id, 'pause')}
                        >
                          Pause
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          variant="outline"
                          loading={busy === `${source.id}:start`}
                          icon={<Play className="w-3.5 h-3.5" />}
                          onClick={() => handleAction(source.id, 'start')}
                        >
                          Start
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="danger"
                        loading={busy === `${source.id}:delete`}
                        icon={<Trash2 className="w-3.5 h-3.5" />}
                        onClick={() => handleAction(source.id, 'delete')}
                      >
                        Delete
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Card>
    </div>
  );
};

export default LiveFeedPage;

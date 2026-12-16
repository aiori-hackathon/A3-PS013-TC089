import React, { useState, useEffect, useRef } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle2,
  Database,
  FileCode,
  FolderPlus,
  HardDrive,
  Hash,
  Plus,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { investigationsApi, evidenceApi } from '../services/api';
import type { Investigation, EvidenceUploadSummary } from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Select } from '../components/ui/Select';
import { Badge } from '../components/ui/Badge';
import { HashDisplay } from '../components/ui/HashDisplay';
import { PageHeader } from '../components/ui/PageHeader';
import { Notice } from '../components/ui/Notice';
import { Stat } from '../components/ui/Stat';
import { SOURCE_CATEGORIES, INVESTIGATION_CATEGORIES } from '../utils/constants';
import { formatBytes } from '../utils/formatters';

interface QueuedFile {
  file: File;
  sourceSystem: string;
  sourceCategory: string;
  timezoneHint: string;
  referenceYear: string;
  clockSkewSeconds: string;
  progress: number;
  status: 'idle' | 'uploading' | 'completed' | 'error';
  result?: EvidenceUploadSummary;
  errorMessage?: string;
}

export const LogIngestion: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();

  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [selectedInvId, setSelectedInvId] = useState<string>('');
  const [isCreatingNewInv, setIsCreatingNewInv] = useState(false);
  const [newInvName, setNewInvName] = useState('');
  const [newInvCategory, setNewInvCategory] = useState<string>(INVESTIGATION_CATEGORIES[0]);

  const [queuedFiles, setQueuedFiles] = useState<QueuedFile[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const [isUploading, setIsUploading] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const fetchInvs = async () => {
      try {
        const res = await investigationsApi.list();
        const list = Array.isArray(res.data) ? res.data : [];
        setInvestigations(list);

        const paramId = searchParams.get('investigation_id');
        if (paramId && list.some((i) => i.id === paramId)) {
          setSelectedInvId(paramId);
        } else if (list.length > 0 && !selectedInvId) {
          setSelectedInvId(list[0].id);
        }
      } catch {
        toast.error('Failed to load active investigations');
      }
    };
    fetchInvs();
  }, [searchParams, selectedInvId]);

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => {
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      appendFiles(Array.from(e.dataTransfer.files));
    }
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      appendFiles(Array.from(e.target.files));
    }
  };

  const appendFiles = (files: File[]) => {
    const acceptedFiles = files.filter((file) => {
      const name = file.name.toLowerCase();
      return name !== 'scenario_metadata.json' && name !== 'scenario.json';
    });
    const skippedCount = files.length - acceptedFiles.length;
    if (skippedCount > 0) {
      toast.error(`${skippedCount} scenario metadata file(s) skipped — upload only the log artifacts`);
    }
    if (acceptedFiles.length === 0) return;

    const newItems: QueuedFile[] = acceptedFiles.map((file) => {
      const lowerName = file.name.toLowerCase();
      let defaultCategory: string = SOURCE_CATEGORIES[0];
      if (lowerName.includes('firewall') || lowerName.includes('palo') || lowerName.includes('fw')) {
        defaultCategory = 'Firewall / Perimeter';
      } else if (lowerName.includes('auth') || lowerName.includes('login') || lowerName.includes('security')) {
        defaultCategory = 'Authentication / IAM';
      } else if (lowerName.includes('access') || lowerName.includes('nginx') || lowerName.includes('apache')) {
        defaultCategory = 'Web Server / Application';
      } else if (lowerName.includes('sysmon') || lowerName.includes('win') || lowerName.includes('evtx')) {
        defaultCategory = 'Endpoint / OS';
      }

      return {
        file,
        sourceSystem: 'ENDPOINT-PRIMARY',
        sourceCategory: defaultCategory,
        timezoneHint: 'UTC',
        referenceYear: '',
        clockSkewSeconds: '0',
        progress: 0,
        status: 'idle',
      };
    });

    setQueuedFiles((prev) => [...prev, ...newItems]);
  };

  const removeQueuedFile = (index: number) => {
    setQueuedFiles((prev) => prev.filter((_, idx) => idx !== index));
  };

  const updateQueuedFile = (index: number, updates: Partial<QueuedFile>) => {
    setQueuedFiles((prev) =>
      prev.map((item, idx) => (idx === index ? { ...item, ...updates } : item))
    );
  };

  const waitForProcessingJob = async (
    jobId: string,
    index: number,
    uploaded: EvidenceUploadSummary
  ) => {
    const startedAt = Date.now();
    while (true) {
      const res = await evidenceApi.getProcessingJob(jobId);
      const job = res.data;
      const merged: EvidenceUploadSummary = {
        ...uploaded,
        records_processed: job.total_records,
        parsed_ok: job.parsed_ok,
        parsed_partial: job.parsed_partial,
        parsed_failed: job.parsed_failed,
        missing_timestamps: job.missing_timestamps,
        status: job.status,
      };

      if (job.status === 'COMPLETED' || job.status === 'PARTIAL') {
        updateQueuedFile(index, { status: 'completed', progress: 100, result: merged });
        toast.success(`Ingested & parsed: ${uploaded.filename}`);
        return;
      }

      if (job.status === 'FAILED') {
        const message = job.errors?.length ? job.errors.join('; ') : 'Background processing failed';
        updateQueuedFile(index, { status: 'error', progress: 100, result: merged, errorMessage: message });
        toast.error(`Failed to process ${uploaded.filename}`);
        return;
      }

      updateQueuedFile(index, { status: 'uploading', progress: 98, result: merged });
      if (Date.now() - startedAt > 60 * 60 * 1000) {
        throw new Error('Processing timed out after 60 minutes');
      }
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  };

  const handleUploadAll = async () => {
    let targetInvId = selectedInvId;

    if (isCreatingNewInv) {
      if (!newInvName.trim()) {
        toast.error('Investigation name is required');
        return;
      }
      try {
        const createRes = await investigationsApi.create({
          name: newInvName.trim(),
          category: newInvCategory,
        });
        targetInvId = createRes.data.id;
        setSelectedInvId(targetInvId);
        setIsCreatingNewInv(false);
        window.dispatchEvent(new Event('vigilance_investigations_changed'));
      } catch {
        toast.error('Failed to create new investigation for upload');
        return;
      }
    }

    if (!targetInvId) {
      toast.error('Please select or create an investigation first');
      return;
    }

    if (queuedFiles.length === 0) {
      toast.error('No files queued for ingestion');
      return;
    }

    setIsUploading(true);

    for (const [i, item] of queuedFiles.entries()) {
      if (item.status === 'completed') continue;

      updateQueuedFile(i, { status: 'uploading', progress: 10 });

      const formData = new FormData();
      formData.append('files', item.file);
      formData.append('investigation_id', targetInvId);
      formData.append('source_system', item.sourceSystem);
      formData.append('source_category', item.sourceCategory);
      if (item.timezoneHint) {
        formData.append('timezone_hint', item.timezoneHint);
      }
      if (item.referenceYear.trim()) {
        formData.append('reference_year', item.referenceYear.trim());
      }
      if (item.clockSkewSeconds.trim()) {
        formData.append('clock_skew_seconds', item.clockSkewSeconds.trim());
      }

      try {
        const res = await evidenceApi.upload(formData, (progressEvent) => {
          if (progressEvent.total) {
            const pct = Math.round((progressEvent.loaded * 100) / progressEvent.total);
            updateQueuedFile(i, { progress: Math.max(10, Math.min(95, pct)) });
          }
        });

        const uploaded = Array.isArray(res.data) ? res.data[0] : res.data;
        updateQueuedFile(i, { status: 'uploading', progress: 95, result: uploaded });

        if (uploaded.job_id && uploaded.status === 'PROCESSING') {
          await waitForProcessingJob(uploaded.job_id, i, uploaded);
        } else {
          updateQueuedFile(i, {
            status: 'completed',
            progress: 100,
            result: uploaded,
          });
          toast.success(`Ingested & parsed: ${item.file.name}`);
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Upload failed';
        updateQueuedFile(i, {
          status: 'error',
          errorMessage: msg,
        });
        toast.error(`Failed to ingest ${item.file.name}`);
      }
    }

    setIsUploading(false);
  };

  const completedCount = queuedFiles.filter((f) => f.status === 'completed').length;
  const pendingCount = queuedFiles.filter((f) => f.status !== 'completed').length;
  const queuedBytes = queuedFiles.reduce((sum, item) => sum + item.file.size, 0);
  const selectedInvestigation = investigations.find((item) => item.id === selectedInvId);
  const step1Active = true;
  const step2Active = queuedFiles.length > 0;
  const step3Active = queuedFiles.length > 0;
  const step4Active = completedCount > 0;

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Collection / Evidence intake"
        title="Intake"
        description="Seal raw log artifacts with a SHA-256 baseline, normalize their time series, and bind every parsed event to a case."
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={() => navigate('/evidence')}>Evidence repository</Button>
            <Button variant="outline" size="sm" icon={<ArrowRight className="h-3.5 w-3.5" />} onClick={() => navigate(`/timeline${selectedInvId ? `?investigation_id=${selectedInvId}` : ''}`)}>Open timeline</Button>
          </>
        }
        meta={
          <>
            <Badge variant="MATCH" size="sm" label="SHA-256 sealed" dot />
            <span className="font-mono text-[10px] text-vig-text-muted">Original artifacts are never altered</span>
          </>
        }
      />

      {searchParams.get('from') === 'timeline' && (
        <Notice tone="info" title="Timeline import uses the evidence custody path">
          The file is hashed, baselined, parsed, and normalized like any other evidence artifact. Exported tag and annotation columns are preserved in the parsed record, but collaboration tags and notes are not reattached automatically.
        </Notice>
      )}

      <div className="step-rail">
        <div className={`step-rail-item ${step1Active ? 'is-active' : ''}`}><span>01</span><div><strong>Target case</strong><small>Choose custody destination</small></div></div>
        <div className="step-rail-connector"></div>
        <div className={`step-rail-item ${step2Active ? 'is-active' : ''}`}><span>02</span><div><strong>Queue artifacts</strong><small>Drop raw log files</small></div></div>
        <div className="step-rail-connector"></div>
        <div className={`step-rail-item ${step3Active ? 'is-active' : ''}`}><span>03</span><div><strong>Describe source</strong><small>Timezone and clock context</small></div></div>
        <div className="step-rail-connector"></div>
        <div className={`step-rail-item ${step4Active ? 'is-active' : ''}`}><span>04</span><div><strong>Seal & parse</strong><small>Hash, normalize, detect</small></div></div>
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.45fr)_minmax(300px,0.55fr)]">
        <Card hover={false}>
          <CardHeader title="01 / Target investigation" subtitle="Baselines and normalized events are bound to this case." eyebrow="Custody destination" />
          <div className="p-4 pt-3">
            {!isCreatingNewInv ? (
              <div className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
                  <Select label="Target case" value={selectedInvId} onChange={(e) => setSelectedInvId(e.target.value)}>
                    {investigations.map((inv) => (
                      <option key={inv.id} value={inv.id}>[{inv.category.toUpperCase()}] {inv.name}</option>
                    ))}
                  </Select>
                  <Button type="button" variant="secondary" icon={<Plus className="h-3.5 w-3.5" />} onClick={() => setIsCreatingNewInv(true)}>Create case</Button>
                </div>
                {selectedInvestigation && (
                  <div className="flex flex-wrap items-center gap-2 rounded-xl border border-vig-border bg-vig-bg/45 px-3 py-2.5">
                    <Badge variant={selectedInvestigation.status} size="sm" label={selectedInvestigation.status} dot />
                    <span className="font-mono text-[10px] text-vig-text-muted">{selectedInvestigation.event_count ?? 0} events</span>
                    <span className="h-1 w-1 rounded-full bg-vig-border-strong" />
                    <span className="min-w-0 truncate font-mono text-[10px] text-vig-text-muted">{selectedInvestigation.id}</span>
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-3 rounded-xl border border-vig-border bg-vig-bg/45 p-3.5">
                <div className="flex items-center justify-between gap-3">
                  <span className="mono-label text-vig-accent">Initialize new case inline</span>
                  <Button variant="ghost" size="sm" onClick={() => setIsCreatingNewInv(false)}>Use existing</Button>
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Input label="Investigation name" placeholder="e.g. INC-2026-PCAP-DEEPDIVE" value={newInvName} onChange={(e) => setNewInvName(e.target.value)} />
                  <Select label="Threat category" value={newInvCategory} onChange={(e) => setNewInvCategory(e.target.value)} options={INVESTIGATION_CATEGORIES.map((c) => ({ value: c, label: c }))} />
                </div>
              </div>
            )}
          </div>
        </Card>

        <Card hover={false}>
          <CardHeader title="Intake summary" eyebrow="Before sealing" />
          <div className="space-y-2.5 p-4 pt-3">
            <div className="flex items-center justify-between border-b border-vig-border pb-2 font-mono text-[10px]">
              <span className="text-vig-text-muted">Queued artifacts</span>
              <span className="text-vig-text-primary">{queuedFiles.length}</span>
            </div>
            <div className="flex items-center justify-between border-b border-vig-border pb-2 font-mono text-[10px]">
              <span className="text-vig-text-muted">Pending</span>
              <span className="text-vig-warning">{pendingCount}</span>
            </div>
            <div className="flex items-center justify-between border-b border-vig-border pb-2 font-mono text-[10px]">
              <span className="text-vig-text-muted">Sealed</span>
              <span className="text-vig-success">{completedCount}</span>
            </div>
            <div className="flex items-center justify-between font-mono text-[10px]">
              <span className="text-vig-text-muted">Source volume</span>
              <span className="text-vig-text-primary">{formatBytes(queuedBytes)}</span>
            </div>
            <div className="flex gap-2.5 rounded-lg border border-vig-success/20 bg-vig-success/[0.05] p-3">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-vig-success" />
              <p className="text-[11px] leading-relaxed text-vig-text-secondary">Files are hashed on receipt. The original bitstream is preserved; parsing only creates derived records.</p>
            </div>
          </div>
        </Card>
      </div>

      <Card hover={false}>
        <CardHeader title="02 / Queue log artifacts" subtitle="JSON/NDJSON, Syslog (RFC 3164/5424), CEF/LEEF, Windows Event Logs, CLF, ELF/W3C, CSV/TSV, logfmt, and GELF." eyebrow="Raw evidence" />
        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          className={`group relative grid min-h-[190px] cursor-pointer place-items-center overflow-hidden rounded-xl border border-dashed px-5 py-8 text-center transition-all ${
            isDragging
              ? 'border-vig-accent bg-vig-accent/[0.07]'
              : 'border-vig-border-strong bg-vig-bg/35 hover:border-vig-accent/45 hover:bg-vig-accent/[0.025]'
          }`}
        >
          <input type="file" ref={fileInputRef} multiple className="hidden" onChange={handleFileSelect} />
          <div className="relative flex max-w-xl flex-col items-center">
            <div className={`mb-3 grid h-12 w-12 place-items-center rounded-xl border transition-colors ${isDragging ? 'border-vig-accent/40 bg-vig-accent/10 text-vig-accent' : 'border-vig-border bg-vig-surface-alt text-vig-text-secondary group-hover:text-vig-accent'}`}>
              <Upload className="h-5 w-5" />
            </div>
            <h4 className="text-sm font-semibold text-vig-text-primary">Drop forensic log files here</h4>
            <p className="mt-1 text-xs leading-relaxed text-vig-text-muted">or click to browse local storage. Multiple files are accepted and queued for individual source context.</p>
            <div className="mt-3 flex flex-wrap justify-center gap-1.5">
              <span className="chip">JSON</span>
              <span className="chip">SYSLOG</span>
              <span className="chip">CEF / LEEF</span>
              <span className="chip">WINDOWS EVENTS</span>
              <span className="chip">CLF</span>
              <span className="chip">ELF / W3C</span>
              <span className="chip">CSV / TSV</span>
              <span className="chip">LOGFMT</span>
              <span className="chip">GELF</span>
            </div>
          </div>
        </div>
      </Card>

      {queuedFiles.length > 0 && (
        <Card className="p-0" hover={false}>
          <div className="flex flex-col gap-3 border-b border-vig-border p-4 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <div className="mono-label">03 / Ingestion queue</div>
              <h2 className="mt-1 flex items-center gap-2 text-sm font-semibold text-vig-text-primary"><FileCode className="h-4 w-4 text-vig-accent" />{queuedFiles.length} artifact{queuedFiles.length === 1 ? '' : 's'} staged</h2>
              <p className="mt-1 text-[11px] text-vig-text-muted">Set source context per artifact before sealing.</p>
            </div>
            <div className="action-row">
              <Button variant="ghost" size="sm" onClick={() => setQueuedFiles([])} disabled={isUploading}>Clear queue</Button>
              <Button loading={isUploading} disabled={isUploading || pendingCount === 0} icon={<ShieldCheck className="h-3.5 w-3.5" />} onClick={handleUploadAll}>Seal {pendingCount} artifact{pendingCount === 1 ? '' : 's'}</Button>
            </div>
          </div>

          <div className="divide-y divide-vig-border">
            {queuedFiles.map((item, idx) => (
              <div key={idx} className="space-y-3 p-4">
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-vig-border bg-vig-surface-alt text-vig-info"><HardDrive className="h-3.5 w-3.5" /></span>
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-vig-text-primary">{item.file.name}</div>
                      <div className="mt-0.5 font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">{formatBytes(item.file.size)} · {item.file.type || 'log artifact'}</div>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    {item.status === 'completed' && <Badge variant="MATCH" size="sm" label="Sealed & parsed" dot />}
                    {item.status === 'uploading' && <Badge variant="INFO" size="sm" label="Hashing / parsing" dot />}
                    {item.status === 'error' && <Badge variant="MISMATCH" size="sm" label="Failed" dot />}
                    {item.status === 'idle' && <Badge variant="PENDING" size="sm" label="Staged" dot />}
                    {(item.status === 'idle' || item.status === 'error') && (
                      <button onClick={() => removeQueuedFile(idx)} className="grid h-7 w-7 place-items-center rounded-lg text-vig-text-muted transition-colors hover:bg-vig-danger/10 hover:text-vig-danger" title="Remove from queue"><X className="h-3.5 w-3.5" /></button>
                    )}
                  </div>
                </div>

                {item.status === 'uploading' && (
                  <div className="space-y-1.5">
                    <div className="h-1 overflow-hidden rounded-full bg-vig-surface-alt">
                      <div className="h-full rounded-full bg-vig-accent transition-all duration-300" style={{ width: `${item.progress}%` }} />
                    </div>
                    <p className="font-mono text-[9px] text-vig-text-muted">
                      {item.result ? `Processing ${item.result.records_processed.toLocaleString()} records…` : 'Streaming artifact to custody storage…'}
                    </p>
                  </div>
                )}

                {item.status === 'error' && item.errorMessage && (
                  <div className="rounded-lg border border-vig-danger/25 bg-vig-danger/[0.06] p-2.5 font-mono text-[10px] text-vig-danger break-words">{item.errorMessage}</div>
                )}

                {item.status === 'idle' && item.file.size > 25 * 1024 * 1024 && (
                  <Notice tone="warning" title="Large artifact">
                    The file is streamed to disk and parsed in the background. Processing may take several minutes; this queue will poll for progress.
                  </Notice>
                )}

                {item.status !== 'completed' ? (
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-5">
                    <Input label="Source system / host" placeholder="e.g. DC-01, AWS-S3-PROD" value={item.sourceSystem} disabled={isUploading} onChange={(e) => updateQueuedFile(idx, { sourceSystem: e.target.value })} />
                    <Select label="Telemetry category" value={item.sourceCategory} disabled={isUploading} onChange={(e) => updateQueuedFile(idx, { sourceCategory: e.target.value })} options={SOURCE_CATEGORIES.map((c) => ({ value: c, label: c }))} />
                    <Input label="Timezone hint" placeholder="UTC or America/New_York" value={item.timezoneHint} disabled={isUploading} onChange={(e) => updateQueuedFile(idx, { timezoneHint: e.target.value })} />
                    <Input label="Reference year" placeholder="e.g. 2018 for syslog" value={item.referenceYear} disabled={isUploading} onChange={(e) => updateQueuedFile(idx, { referenceYear: e.target.value })} />
                    <Input label="Clock skew (sec)" placeholder="-300 if 5 min ahead" value={item.clockSkewSeconds} disabled={isUploading} onChange={(e) => updateQueuedFile(idx, { clockSkewSeconds: e.target.value })} />
                  </div>
                ) : (
                  <div className="flex flex-col gap-3 rounded-lg border border-vig-border bg-vig-bg/45 p-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="mono-label">SHA-256</span>
                      <HashDisplay hash={item.result?.sha256 || ''} truncate />
                      {!!item.result?.clock_skew_seconds && <span className="font-mono text-[9px] text-vig-text-muted">skew {item.result.clock_skew_seconds}s</span>}
                    </div>
                    <Button size="sm" variant="ghost" onClick={() => navigate(`/timeline?investigation_id=${selectedInvId}`)} icon={<ArrowRight className="h-3.5 w-3.5 text-vig-accent" />}>Inspect timeline</Button>
                  </div>
                )}
              </div>
            ))}
          </div>

          {completedCount > 0 && (
            <div className="flex flex-col gap-3 border-t border-vig-border bg-vig-success/[0.035] p-4 sm:flex-row sm:items-center sm:justify-between">
              <span className="flex items-center gap-2 font-mono text-[10px] text-vig-success"><CheckCircle2 className="h-3.5 w-3.5" />{completedCount} artifact{completedCount === 1 ? '' : 's'} sealed, parsed, and bound to the case.</span>
              <Button variant="secondary" size="sm" icon={<Database className="h-3.5 w-3.5" />} onClick={() => navigate(`/investigations/${selectedInvId}`)}>Open case file</Button>
            </div>
          )}
        </Card>
      )}

      <div className="grid gap-3 sm:grid-cols-3">
        <Stat label="Baseline" value="SHA-256" icon={<Hash className="h-4 w-4" />} tone="accent" detail="Computed before parsing" />
        <Stat label="Time normalization" value="TZ aware" icon={<FolderPlus className="h-4 w-4" />} tone="info" detail="Year and skew hints supported" />
        <Stat label="Custody" value="Preserved" icon={<ShieldCheck className="h-4 w-4" />} tone="success" detail="Originals never modified" />
      </div>
    </div>
  );
};

export default LogIngestion;

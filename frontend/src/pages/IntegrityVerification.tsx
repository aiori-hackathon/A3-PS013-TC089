import React, { useState, useEffect, useCallback } from 'react';
import {
  FileCode,
  Fingerprint,
  HardDrive,
  Link2,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { evidenceApi, integrityApi, demoApi } from '../services/api';
import type {
  EvidenceFile,
  IntegrityVerification as VerificationType,
  IntegrityChainResult,
  RTMStatus,
} from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Notice } from '../components/ui/Notice';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';
import { EmptyState } from '../components/ui/EmptyState';
import { PageHeader } from '../components/ui/PageHeader';
import { Stat } from '../components/ui/Stat';
import { CaseSelector } from '../components/ui/CaseSelector';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/ui/Table';
import { HashDisplay } from '../components/ui/HashDisplay';
import { formatBytes, formatDate } from '../utils/formatters';
import { useInvestigations } from '../hooks/useInvestigations';
import { investigationsApi } from '../services/api';

export const IntegrityVerificationPage: React.FC = () => {
  const { investigations, activeInvestigationId, selectActiveInvestigation } = useInvestigations();
  const selectedInvId = activeInvestigationId;
  const [evidenceList, setEvidenceList] = useState<EvidenceFile[]>([]);
  const [loading, setLoading] = useState(true);

  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [activeResult, setActiveResult] = useState<VerificationType | null>(null);
  const [activeFile, setActiveFile] = useState<EvidenceFile | null>(null);

  const [history, setHistory] = useState<VerificationType[]>([]);
  const [chain, setChain] = useState<IntegrityChainResult | null>(null);
  const [rtm, setRtm] = useState<RTMStatus | null>(null);
  const [rtmLoading, setRtmLoading] = useState(false);
  const [demoMode, setDemoMode] = useState(false);
  const [tamperedIds, setTamperedIds] = useState<Set<string>>(new Set());
  const [tamperingId, setTamperingId] = useState<string | null>(null);

  useEffect(() => {
    demoApi
      .status()
      .then((res) => setDemoMode(Boolean(res.data?.demo_mode)))
      .catch(() => setDemoMode(false));
  }, []);

  const loadEvidence = useCallback(async () => {
    if (!selectedInvId) {
      setEvidenceList([]);
      setHistory([]);
      setChain(null);
      setLoading(false);
      return;
    }
    try {
      setLoading(true);
      const [res, chainRes] = await Promise.all([
        investigationsApi.getEvidence(selectedInvId),
        integrityApi.chain(selectedInvId),
      ]);
      setChain(chainRes.data);
      integrityApi.runtime().then((runtimeRes) => setRtm(runtimeRes.data)).catch(() => setRtm(null));
      const evs = Array.isArray(res.data) ? res.data : [];
      setEvidenceList(evs);

      if (evs.length > 0) {
        const histResults = await Promise.allSettled(
          evs.map((ev) => evidenceApi.getVerifications(ev.id))
        );
        const combined = histResults.flatMap((result) =>
          result.status === 'fulfilled' && Array.isArray(result.value.data)
            ? result.value.data
            : []
        );
        combined.sort(
          (a, b) => new Date(b.verified_at).getTime() - new Date(a.verified_at).getTime()
        );
        setHistory(combined);
      } else {
        setHistory([]);
      }
    } catch {
      toast.error('Failed to load evidence files for case');
      setEvidenceList([]);
      setHistory([]);
      setChain(null);
    } finally {
      setLoading(false);
    }
  }, [selectedInvId]);

  useEffect(() => {
    loadEvidence();
  }, [loadEvidence]);

  const handleRuntimeCheck = async () => {
    try {
      setRtmLoading(true);
      const res = await integrityApi.runtimeCheck();
      setRtm(res.data);
      if (res.data.mismatches.length === 0) {
        toast.success(`RTM checked ${res.data.files_checked} evidence file(s): no tampering`);
      } else {
        toast.error(`RTM detected ${res.data.mismatches.length} integrity issue(s)`);
      }
    } catch {
      toast.error('Runtime tamper check failed');
    } finally {
      setRtmLoading(false);
    }
  };

  const handleDemoTamper = async (ev: EvidenceFile) => {
    try {
      setTamperingId(ev.id);
      await evidenceApi.demoTamper(ev.id);
      setTamperedIds((prev) => new Set(prev).add(ev.id));
      toast('Artifact modified — run Verify or RTM to see the mismatch');
      await loadEvidence();
    } catch {
      toast.error('Demo tamper request failed');
    } finally {
      setTamperingId(null);
    }
  };

  const handleDemoRestore = async (ev: EvidenceFile) => {
    try {
      setTamperingId(ev.id);
      await evidenceApi.demoRestore(ev.id);
      setTamperedIds((prev) => {
        const next = new Set(prev);
        next.delete(ev.id);
        return next;
      });
      toast.success('Original artifact restored');
      await loadEvidence();
    } catch {
      toast.error('Demo restore request failed');
    } finally {
      setTamperingId(null);
    }
  };

  const handleVerify = async (ev: EvidenceFile) => {
    try {
      setVerifyingId(ev.id);
      setActiveFile(ev);
      const res = await evidenceApi.verify(ev.id);
      setActiveResult(res.data);

      if (res.data?.result === 'MATCH') {
        toast.success(`Integrity MATCH for ${ev.original_filename}`);
      } else if (res.data?.result === 'MISMATCH') {
        toast.error(`ALERT: SHA-256 hash MISMATCH for ${ev.original_filename}!`);
      }

      if (res.data) {
        setHistory((prev) => [res.data, ...prev]);
      }
    } catch {
      toast.error('Verification failed to execute');
    } finally {
      setVerifyingId(null);
    }
  };

  const mismatchCount = rtm?.mismatches.length ?? 0;
  const rtmNotChecked = !rtm;
  const rtmDisabled = rtm ? !rtm.enabled : false;
  const rtmNoFiles = rtm ? rtm.files_checked === 0 : false;
  const rtmNeutral = rtmNotChecked || rtmDisabled || rtmNoFiles;
  const rtmTone: 'default' | 'success' | 'danger' = rtmNotChecked
    ? 'default'
    : mismatchCount > 0
      ? 'danger'
      : rtmNeutral
        ? 'default'
        : 'success';

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Custody / Integrity assurance"
        title="Integrity and custody"
        description="Recalculate SHA-256 baselines, validate the append-only audit chain, and monitor stored evidence for runtime tampering."
        actions={
          <>
            <CaseSelector investigations={investigations} value={selectedInvId || ''} onChange={(value) => { selectActiveInvestigation(value); setActiveResult(null); }} label="Case" className="w-full sm:w-72" />
            <Button variant="secondary" size="sm" loading={rtmLoading} icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={handleRuntimeCheck}>Run RTM</Button>
          </>
        }
        meta={
          <>
            <Badge variant={chain?.verified ? 'MATCH' : chain ? 'MISMATCH' : 'PENDING'} size="sm" label={chain?.verified ? 'Chain verified' : chain ? 'Chain broken' : 'Chain pending'} dot />
            <span className="font-mono text-[10px] text-vig-text-muted">{evidenceList.length} baseline artifact(s)</span>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <Stat label="Audit chain" value={chain ? (chain.verified ? 'Verified' : 'Broken') : '—'} icon={<Link2 className="h-4 w-4" />} tone={chain?.verified ? 'success' : chain ? 'danger' : 'default'} detail={chain ? `${chain.record_count} chained records` : 'Awaiting case data'} />
        <Stat label="Evidence files" value={evidenceList.length} icon={<HardDrive className="h-4 w-4" />} tone="info" detail="Sealed baselines" />
        <Stat label="Last verification" value={history[0] ? history[0].result : '—'} icon={<Fingerprint className="h-4 w-4" />} tone={history[0]?.result === 'MATCH' ? 'success' : history[0]?.result === 'MISMATCH' ? 'danger' : 'default'} detail={history[0] ? formatDate(history[0].verified_at, 'MMM d, HH:mm') : 'No recalculation yet'} />
        <Stat
          label="RTM"
          value={
            rtmNotChecked
              ? 'Not checked'
              : mismatchCount > 0
                ? `${mismatchCount} issue(s)`
                : rtmNoFiles
                  ? 'Not checked'
                  : rtmDisabled
                    ? 'Disabled'
                    : 'No issues'
          }
          icon={<ShieldCheck className="h-4 w-4" />}
          tone={rtmTone}
          detail={
            rtm?.last_check_at
              ? `Checked ${formatDate(rtm.last_check_at, 'MMM d, HH:mm')}`
              : rtm
                ? rtmDisabled
                  ? 'Monitoring disabled'
                  : rtmNoFiles
                    ? 'No files checked'
                    : 'Not checked yet'
                : 'Not checked yet'
          }
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card hover={false} glow={Boolean(chain && !chain.verified)}>
          <CardHeader
            title="Append-only audit chain"
            subtitle="Each custody record is linked to the previous record's digest."
            eyebrow="Chain of custody"
            action={<Badge variant={chain?.verified ? 'MATCH' : chain ? 'MISMATCH' : 'PENDING'} label={chain?.verified ? 'Verified' : chain ? 'Broken' : 'Pending'} size="sm" dot />}
          />
          {chain ? (
            <div className="space-y-3 p-4 pt-3">
              <div className="flex items-center gap-3">
                <span className={`grid h-9 w-9 place-items-center rounded-xl ${chain.verified ? 'bg-vig-success/10 text-vig-success' : 'bg-vig-danger/10 text-vig-danger'}`}><Link2 className="h-4 w-4" /></span>
                <div>
                  <div className="font-mono text-[10px] uppercase tracking-wider text-vig-text-muted">Head digest</div>
                  <div className="mt-0.5 break-all font-mono text-[10px] text-vig-text-secondary">{chain.head_hash || 'No records'}</div>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2 border-t border-vig-border pt-3">
                <div><span className="mono-label">Records</span><div className="mt-1 font-mono text-sm text-vig-text-primary">{chain.record_count}</div></div>
                <div><span className="mono-label">Status</span><div className={`mt-1 font-mono text-sm ${chain.verified ? 'text-vig-success' : 'text-vig-danger'}`}>{chain.verified ? 'INTACT' : 'BROKEN'}</div></div>
              </div>
              {chain.broken_at_sequence != null && <Notice tone="danger" title={`Chain break at sequence ${chain.broken_at_sequence}`}>A custody record does not match its expected predecessor digest.</Notice>}
              {chain.evidence_mismatches.length > 0 && <Notice tone="danger" title={`${chain.evidence_mismatches.length} baseline mismatch(es)`}>{chain.evidence_mismatches.join(' · ')}</Notice>}
            </div>
          ) : (
            <p className="p-4 pt-3 font-mono text-[10px] text-vig-text-muted">No audit chain is available for this case.</p>
          )}
        </Card>

        <Card hover={false} glow={mismatchCount > 0}>
          <CardHeader
            title="Runtime tamper monitoring"
            subtitle="Re-hashes stored evidence and validates signed manifests."
            eyebrow="Continuous check"
            action={<Badge variant={mismatchCount > 0 ? 'MISMATCH' : rtm ? 'MATCH' : 'PENDING'} label={rtm ? `${mismatchCount} issue(s)` : 'Not run'} size="sm" dot />}
          />
          <div className="space-y-3 p-4 pt-3">
            <div className="grid grid-cols-2 gap-2">
              <div><span className="mono-label">Files checked</span><div className="mt-1 font-mono text-sm text-vig-text-primary">{rtm?.files_checked ?? '—'}</div></div>
              <div><span className="mono-label">Last run</span><div className="mt-1 font-mono text-[10px] text-vig-text-secondary">{rtm?.last_check_at ? formatDate(rtm.last_check_at, 'yyyy-MM-dd HH:mm') : '—'}</div></div>
            </div>
            {rtm && rtm.mismatches.length > 0 ? (
              <div className="space-y-1.5">
                {rtm.mismatches.map((item) => (
                  <div key={`${item.evidence_id}-${item.hash_status}`} className="rounded-lg border border-vig-danger/25 bg-vig-danger/[0.06] p-2 font-mono text-[10px] text-vig-danger">
                    <div className="font-medium">{item.filename}</div>
                    <div className="mt-0.5 text-vig-danger/80">hash={item.hash_status} · manifest={item.manifest_status}</div>
                  </div>
                ))}
              </div>
            ) : rtmNotChecked ? (
              <Notice tone="info" title="Not checked">
                Run an RTM check to re-verify stored evidence against sealed baselines and manifests.
              </Notice>
            ) : rtmDisabled ? (
              <Notice tone="info" title="Monitoring disabled">
                Runtime tamper monitoring is disabled in the current environment.
              </Notice>
            ) : rtmNoFiles ? (
              <Notice tone="info" title="Not checked">
                No evidence files were checked in the last run (no sealed baselines for this scope).
              </Notice>
            ) : (
              <Notice tone="success" title="No runtime mismatches">
                All {rtm.files_checked} checked artifact(s) match their baselines and manifests.
              </Notice>
            )}
            <div className="flex items-center justify-between border-t border-vig-border pt-3">
              <span className="font-mono text-[9px] text-vig-text-muted">{rtm ? `Interval ${rtm.interval_seconds}s · ${rtm.enabled ? 'enabled' : 'disabled'}` : 'No runtime status'}</span>
              <Button size="sm" variant="outline" loading={rtmLoading} icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={handleRuntimeCheck}>Check now</Button>
            </div>
          </div>
        </Card>
      </div>

      {activeResult && activeFile && (
        <Card glow className={activeResult.result === 'MATCH' ? 'border-vig-success/35' : 'border-vig-danger/35'} hover={false}>
          <CardHeader title={`Verification ${activeResult.result}`} subtitle={`${activeFile.original_filename} · ${formatBytes(activeFile.file_size)} · ${formatDate(activeResult.verified_at)}`} eyebrow="Latest recalculation" action={<Badge variant={activeResult.result} label={activeResult.result} size="sm" dot />} />
          <div className="space-y-3">
            <Notice tone={activeResult.result === 'MATCH' ? 'success' : activeResult.result === 'MISMATCH' ? 'danger' : 'warning'} title={activeResult.result === 'MATCH' ? 'Bitstream parity confirmed' : activeResult.result === 'MISMATCH' ? 'Stored file differs from baseline' : 'Verification error'}>
              {activeResult.result === 'MATCH'
                ? 'The recalculated SHA-256 exactly matches the sealed ingestion baseline.'
                : activeResult.result === 'MISMATCH'
                  ? 'The recalculated SHA-256 does not match the sealed baseline. Isolate the artifact and investigate custody.'
                  : 'The hash could not be recalculated for this artifact.'}
            </Notice>
            <div className="grid gap-2 rounded-xl border border-vig-border bg-vig-bg/55 p-3 font-mono text-[10px] lg:grid-cols-2">
              <div><span className="mono-label">Baseline hash</span><div className="mt-1 break-all text-vig-info">{activeResult.original_hash}</div></div>
              <div><span className="mono-label">Recalculated hash</span><div className={`mt-1 break-all ${activeResult.result === 'MATCH' ? 'text-vig-success' : 'text-vig-danger'}`}>{activeResult.recalculated_hash}</div></div>
            </div>
            <p className="text-[11px] leading-relaxed text-vig-text-muted">A matching hash confirms the stored file matches its ingestion baseline. It does not verify authenticity before collection.</p>
          </div>
        </Card>
      )}

      <Card className="p-0" hover={false}>
        <div className="p-4">
          <CardHeader className="border-0 p-0" title="Case evidence baselines" subtitle="Cryptographically sealed artifacts available for validation." eyebrow="Artifacts" action={<Badge variant="INFO" size="sm" label={`${evidenceList.length} sealed`} />} />
        </div>
        {loading ? (
          <div className="py-8"><LoadingSpinner label="Auditing case baselines…" /></div>
        ) : evidenceList.length === 0 ? (
          <div className="p-4"><EmptyState icon={<FileCode className="h-6 w-6" />} title="No evidence files bound to case" description="Ingest log files into this case to record initial baseline hashes." /></div>
        ) : (
          <div className="space-y-2 p-4 pt-0">
            {evidenceList.map((ev) => (
              <div key={ev.id} className="rounded-xl border border-vig-border bg-vig-bg/35 p-3">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex min-w-0 items-start gap-2.5">
                    <span className="mt-0.5 grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-vig-border bg-vig-surface-alt text-vig-info"><HardDrive className="h-3.5 w-3.5" /></span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="truncate text-xs font-medium text-vig-text-primary">{ev.original_filename}</span>
                        <Badge variant="INFO" size="sm" label={ev.file_format || 'FILE'} />
                        {tamperedIds.has(ev.id) && <Badge variant="MISMATCH" size="sm" label="Modified" />}
                      </div>
                      <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 font-mono text-[9px] text-vig-text-muted">
                        <span>{formatBytes(ev.file_size)}</span>
                        <span>{ev.source_system}</span>
                        <span>{formatDate(ev.upload_timestamp, 'yyyy-MM-dd HH:mm')}</span>
                        <span>{ev.processing_status}</span>
                      </div>
                    </div>
                  </div>
                  <div className="action-row shrink-0">
                    <Button size="sm" variant="outline" loading={verifyingId === ev.id} icon={<Fingerprint className="h-3.5 w-3.5 text-vig-success" />} onClick={() => handleVerify(ev)}>Verify</Button>
                    {demoMode && (tamperedIds.has(ev.id) ? (
                      <Button size="sm" variant="secondary" loading={tamperingId === ev.id} onClick={() => handleDemoRestore(ev)}>Restore</Button>
                    ) : (
                      <Button size="sm" variant="danger" loading={tamperingId === ev.id} onClick={() => handleDemoTamper(ev)}>Simulate tamper</Button>
                    ))}
                  </div>
                </div>
                <div className="mt-2 flex flex-col gap-2 border-t border-vig-border pt-2.5 sm:flex-row sm:items-center sm:justify-between">
                  <HashDisplay hash={ev.sha256_hash} truncate />
                  <span className="font-mono text-[9px] text-vig-text-muted">BASELINE · sealed at ingestion</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {history.length > 0 && (
        <Card className="p-0" hover={false}>
          <div className="p-4">
            <CardHeader className="border-0 p-0" title="Verification history" subtitle="Most recent integrity recalculations for this case." eyebrow={`${history.length} run(s)`} />
          </div>
          <Table className="border-0">
            <TableHeader>
              <TableRow>
                <TableHead>Artifact</TableHead>
                <TableHead>Verified at</TableHead>
                <TableHead>Baseline</TableHead>
                <TableHead>Recalculated</TableHead>
                <TableHead className="text-right">Result</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {history.map((item, index) => {
                const artifact = evidenceList.find((ev) => ev.id === item.evidence_id);
                return (
                  <TableRow key={item.id || index}>
                    <TableCell className="max-w-[180px] truncate font-mono text-[10px] text-vig-text-secondary">{artifact?.original_filename || item.evidence_id.slice(0, 8)}</TableCell>
                    <TableCell className="whitespace-nowrap font-mono text-[9px] text-vig-text-muted">{formatDate(item.verified_at, 'yyyy-MM-dd HH:mm:ss')}</TableCell>
                    <TableCell><HashDisplay hash={item.original_hash} truncate /></TableCell>
                    <TableCell><HashDisplay hash={item.recalculated_hash} truncate /></TableCell>
                    <TableCell className="text-right"><Badge variant={item.result} size="sm" label={item.result} /></TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </Card>
      )}
    </div>
  );
};

export default IntegrityVerificationPage;

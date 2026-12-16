import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle,
  Database,
  Download,
  HardDrive,
  Layers,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { evidenceApi, investigationsApi } from '../services/api';
import type { EvidenceFile, Investigation, IntegrityVerification } from '../types';
import { Card } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Input } from '../components/ui/Input';
import { Select } from '../components/ui/Select';
import { Modal } from '../components/ui/Modal';
import { Skeleton } from '../components/ui/Skeleton';
import { EmptyState } from '../components/ui/EmptyState';
import { PageHeader } from '../components/ui/PageHeader';
import { Stat } from '../components/ui/Stat';
import { Notice } from '../components/ui/Notice';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/ui/Table';
import { HashDisplay } from '../components/ui/HashDisplay';
import { formatBytes, formatDate } from '../utils/formatters';

export const EvidenceManagement: React.FC = () => {
  const navigate = useNavigate();
  const [evidenceList, setEvidenceList] = useState<EvidenceFile[]>([]);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState<string>('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedStatus, setSelectedStatus] = useState<string>('ALL');
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verificationResult, setVerificationResult] = useState<IntegrityVerification | null>(null);
  const [verificationFile, setVerificationFile] = useState<EvidenceFile | null>(null);

  const fetchData = useCallback(async () => {
    try {
      setLoading(true);
      const [evRes, invRes] = await Promise.allSettled([
        evidenceApi.listAll(),
        investigationsApi.list(),
      ]);

      if (invRes.status === 'fulfilled') {
        setInvestigations(Array.isArray(invRes.value.data) ? invRes.value.data : []);
      }

      if (evRes.status === 'fulfilled' && Array.isArray(evRes.value.data) && evRes.value.data.length > 0) {
        setEvidenceList(evRes.value.data);
      } else if (invRes.status === 'fulfilled' && Array.isArray(invRes.value.data)) {
        const allEvResults = await Promise.allSettled(
          invRes.value.data.map((investigation) => investigationsApi.getEvidence(investigation.id))
        );
        const combined = allEvResults.flatMap((result) =>
          result.status === 'fulfilled' && Array.isArray(result.value.data) ? result.value.data : []
        );
        setEvidenceList(combined);
      } else {
        setEvidenceList([]);
      }
    } catch {
      toast.error('Failed to load evidence repository');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  const handleVerify = async (evidence: EvidenceFile) => {
    try {
      setVerifyingId(evidence.id);
      setVerificationFile(evidence);
      const response = await evidenceApi.verify(evidence.id);
      setVerificationResult(response.data);
      if (response.data?.result === 'MATCH') {
        toast.success('SHA-256 baseline MATCH confirmed');
      } else if (response.data?.result === 'MISMATCH') {
        toast.error('Critical: evidence hash MISMATCH detected');
      }
    } catch {
      toast.error('Verification query failed');
    } finally {
      setVerifyingId(null);
    }
  };

  const filteredEvidence = evidenceList.filter((evidence) => {
    const query = searchTerm.toLowerCase();
    const matchesInvestigation =
      selectedInvestigationId === 'ALL' || evidence.investigation_id === selectedInvestigationId;
    const matchesSearch =
      evidence.original_filename.toLowerCase().includes(query) ||
      evidence.sha256_hash.toLowerCase().includes(query) ||
      (evidence.source_system || '').toLowerCase().includes(query);
    const matchesStatus =
      selectedStatus === 'ALL' || evidence.processing_status.toUpperCase() === selectedStatus;
    return matchesInvestigation && matchesSearch && matchesStatus;
  });

  const hasActiveFilters =
    Boolean(searchTerm) || selectedInvestigationId !== 'ALL' || selectedStatus !== 'ALL';

  const clearFilters = () => {
    setSearchTerm('');
    setSelectedInvestigationId('ALL');
    setSelectedStatus('ALL');
  };

  const getInvestigationName = (investigationId: string) => {
    const investigation = investigations.find((item) => item.id === investigationId);
    return investigation ? investigation.name : investigationId.slice(0, 8);
  };

  const totalBytes = evidenceList.reduce((sum, evidence) => sum + (evidence.file_size || 0), 0);
  const processedCount = evidenceList.filter((evidence) =>
    ['COMPLETED', 'PARSED', 'PARTIAL'].includes(evidence.processing_status?.toUpperCase())
  ).length;
  const caseCount = new Set(evidenceList.map((evidence) => evidence.investigation_id)).size;

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Custody / Artifact repository"
        title="Evidence repository"
        description="Every artifact keeps its baseline hash, source context, and chain-of-custody record. Verify bitstream parity without opening the original file."
        actions={
          <>
            <Button variant="secondary" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={fetchData}>Refresh</Button>
            <Button size="sm" icon={<Plus className="h-3.5 w-3.5" />} onClick={() => navigate('/ingestion')}>Add evidence</Button>
          </>
        }
        meta={
          <>
            <Badge variant="INFO" size="sm" label={`${filteredEvidence.length} visible`} />
            <span className="font-mono text-[10px] text-vig-text-muted">{evidenceList.length} artifacts across {caseCount} case(s)</span>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <Stat label="Artifacts" value={evidenceList.length} icon={<Database className="h-4 w-4" />} tone="info" detail="Sealed evidence files" />
        <Stat label="Processed" value={processedCount} icon={<CheckCircle className="h-4 w-4" />} tone="success" detail="Parsed or partial" />
        <Stat label="Stored volume" value={formatBytes(totalBytes)} icon={<HardDrive className="h-4 w-4" />} tone="accent" detail="Original bitstream size" />
        <Stat label="Cases covered" value={caseCount} icon={<Layers className="h-4 w-4" />} detail="Distinct investigations" />
      </div>

      <Card className="p-3" hover={false}>
        <div className="grid gap-2.5 lg:grid-cols-[minmax(0,2fr)_minmax(0,1.2fr)_minmax(0,0.8fr)]">
          <Input icon={<Search className="h-3.5 w-3.5" />} placeholder="Search filename, SHA-256, or source system…" value={searchTerm} onChange={(event) => setSearchTerm(event.target.value)} />
          <Select value={selectedInvestigationId} onChange={(event) => setSelectedInvestigationId(event.target.value)}>
            <option value="ALL">All investigations</option>
            {investigations.map((investigation) => (
              <option key={investigation.id} value={investigation.id}>{investigation.name}</option>
            ))}
          </Select>
          <Select value={selectedStatus} onChange={(event) => setSelectedStatus(event.target.value)}>
            <option value="ALL">All statuses</option>
            <option value="PENDING">Pending</option>
            <option value="PROCESSING">Processing</option>
            <option value="COMPLETED">Completed</option>
            <option value="PARTIAL">Partial</option>
            <option value="FAILED">Failed</option>
          </Select>
        </div>
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-vig-border pt-2.5">
          <p className="font-mono text-[10px] uppercase tracking-wider text-vig-text-muted">Showing {filteredEvidence.length} of {evidenceList.length} artifacts</p>
          {hasActiveFilters && <Button size="sm" variant="ghost" icon={<X className="h-3.5 w-3.5" />} onClick={clearFilters}>Clear filters</Button>}
        </div>
      </Card>

      {loading ? (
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
      ) : filteredEvidence.length === 0 ? (
        <EmptyState
          icon={<Database className="h-6 w-6" />}
          title="No evidence files found"
          description={hasActiveFilters ? 'No evidence records match the current filters.' : 'No log or packet-capture files have been ingested yet.'}
          actionLabel={hasActiveFilters ? 'Clear filters' : 'Add evidence'}
          onAction={hasActiveFilters ? clearFilters : () => navigate('/ingestion')}
        />
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Artifact & case</TableHead>
              <TableHead>Source context</TableHead>
              <TableHead>SHA-256 baseline</TableHead>
              <TableHead>Size</TableHead>
              <TableHead>Ingested</TableHead>
              <TableHead>Status</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filteredEvidence.map((evidence) => (
              <TableRow key={evidence.id}>
                <TableCell>
                  <div className="flex min-w-[180px] items-start gap-2">
                    <span className="mt-0.5 grid h-7 w-7 shrink-0 place-items-center rounded-lg border border-vig-border bg-vig-surface-alt text-vig-info"><HardDrive className="h-3.5 w-3.5" /></span>
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-vig-text-primary">{evidence.original_filename}</div>
                      <div className="mt-0.5 max-w-[220px] truncate font-mono text-[9px] text-vig-text-muted">{getInvestigationName(evidence.investigation_id)}</div>
                    </div>
                  </div>
                </TableCell>
                <TableCell>
                  <div className="font-mono text-[10px] text-vig-text-secondary">{evidence.source_system || '—'}</div>
                  <div className="mt-0.5 font-mono text-[9px] text-vig-text-muted">{evidence.source_category || evidence.file_format || '—'}</div>
                </TableCell>
                <TableCell><HashDisplay hash={evidence.sha256_hash} truncate /></TableCell>
                <TableCell className="whitespace-nowrap font-mono text-[10px] text-vig-text-secondary">{formatBytes(evidence.file_size)}</TableCell>
                <TableCell className="whitespace-nowrap font-mono text-[10px] text-vig-text-muted">{formatDate(evidence.upload_timestamp, 'yyyy-MM-dd HH:mm')}</TableCell>
                <TableCell><Badge variant={evidence.processing_status} size="sm" label={evidence.processing_status} /></TableCell>
                <TableCell>
                  <div className="flex flex-wrap items-center justify-end gap-1.5">
                    <Button size="sm" variant="outline" loading={verifyingId === evidence.id} icon={<ShieldCheck className="h-3.5 w-3.5 text-vig-success" />} onClick={() => handleVerify(evidence)}>Verify</Button>
                    <a href={evidenceApi.download(evidence.id)} target="_blank" rel="noopener noreferrer" className="grid h-8 w-8 place-items-center rounded-lg border border-vig-border text-vig-text-muted transition-colors hover:border-vig-border-strong hover:text-vig-text-primary" title="Download evidence"><Download className="h-3.5 w-3.5" /></a>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}

      <Modal isOpen={Boolean(verificationResult)} onClose={() => setVerificationResult(null)} title="Baseline verification" description="Recalculated SHA-256 parity against the sealed ingestion baseline." maxWidth="lg">
        {verificationResult && (
          <div className="space-y-4">
            <Notice tone={verificationResult.result === 'MATCH' ? 'success' : verificationResult.result === 'MISMATCH' ? 'danger' : 'warning'} title={`Integrity status: ${verificationResult.result}`}>
              {verificationResult.result === 'MATCH'
                ? 'The recalculated SHA-256 checksum exactly matches the recorded baseline. The artifact is intact.'
                : verificationResult.result === 'MISMATCH'
                  ? 'The file hash differs from the baseline. Data tampering or bit corruption may have occurred.'
                  : 'Verification could not complete hash calculation.'}
            </Notice>


            <div className="space-y-3 rounded-xl border border-vig-border bg-vig-bg/55 p-3 font-mono text-[10px]">
              {verificationFile && (
                <div>
                  <span className="mono-label block">Artifact</span>
                  <span className="mt-1 block text-xs text-vig-text-primary">{verificationFile.original_filename}</span>
                </div>
              )}
              <div>
                <span className="mono-label block">Original baseline</span>
                <span className="mt-1 block break-all text-vig-info">{verificationResult.original_hash}</span>
              </div>
              <div>
                <span className="mono-label block">Recalculated hash</span>
                <span className={`mt-1 block break-all ${verificationResult.result === 'MATCH' ? 'text-vig-success' : 'text-vig-danger'}`}>{verificationResult.recalculated_hash}</span>
              </div>
              <div>
                <span className="mono-label block">Verified at</span>
                <span className="mt-1 block text-vig-text-muted">{formatDate(verificationResult.verified_at)}</span>
              </div>
            </div>

            <Notice tone="warning" title="Scope of this check">
              A matching hash confirms the stored file matches its ingestion baseline. It does not attest to host authenticity before collection.
            </Notice>

            <div className="flex justify-end">
              <Button variant="secondary" onClick={() => setVerificationResult(null)}>Dismiss</Button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
};

export default EvidenceManagement;

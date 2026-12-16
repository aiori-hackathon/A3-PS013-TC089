import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Archive,
  ArchiveRestore,
  ArrowRight,
  Clock,
  Database,
  FolderOpen,
  PlayCircle,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { investigationsApi, demoApi } from '../services/api';
import type { Investigation, DemoScenario } from '../types';
import { Card } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { Modal } from '../components/ui/Modal';
import { Input } from '../components/ui/Input';
import { Select } from '../components/ui/Select';
import { Textarea } from '../components/ui/Textarea';
import { Skeleton } from '../components/ui/Skeleton';
import { EmptyState } from '../components/ui/EmptyState';
import { PageHeader } from '../components/ui/PageHeader';
import { Notice } from '../components/ui/Notice';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/ui/Table';
import { INVESTIGATION_CATEGORIES } from '../utils/constants';
import { formatDate } from '../utils/formatters';

export const Investigations: React.FC = () => {
  const navigate = useNavigate();
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [filterCategory, setFilterCategory] = useState('ALL');
  const [filterStatus, setFilterStatus] = useState('ALL');
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [category, setCategory] = useState<string>(INVESTIGATION_CATEGORIES[0]);
  const [submitting, setSubmitting] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<Investigation | null>(null);
  const [isDeleting, setIsDeleting] = useState(false);
  const [archivingId, setArchivingId] = useState<string | null>(null);
  const [demoScenarios, setDemoScenarios] = useState<DemoScenario[]>([]);
  const [loadingScenario, setLoadingScenario] = useState<string | null>(null);

  const fetchInvestigations = useCallback(async () => {
    try {
      setLoading(true);
      const response = await investigationsApi.list();
      setInvestigations(Array.isArray(response.data) ? response.data : []);
    } catch {
      toast.error('Failed to load investigations');
      setInvestigations([]);
    } finally {
      setLoading(false);
    }
  }, []);

  const notifyInvestigationsChanged = () => {
    window.dispatchEvent(new Event('vigilance_investigations_changed'));
  };

  const fetchDemoScenarios = useCallback(async () => {
    try {
      const response = await demoApi.getScenarios();
      if (Array.isArray(response.data)) setDemoScenarios(response.data);
    } catch {
      setDemoScenarios([]);
    }
  }, []);

  useEffect(() => {
    fetchInvestigations();
    fetchDemoScenarios();
  }, [fetchInvestigations, fetchDemoScenarios]);

  const handleCreate = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!name.trim()) {
      toast.error('Name is required');
      return;
    }
    try {
      setSubmitting(true);
      const response = await investigationsApi.create({
        name: name.trim(),
        description: description.trim() || undefined,
        category,
      });
      toast.success('Investigation case created');
      setIsModalOpen(false);
      setName('');
      setDescription('');
      fetchInvestigations();
      notifyInvestigationsChanged();
      if (response.data?.id) navigate(`/investigations/${response.data.id}`);
    } catch {
      toast.error('Failed to create investigation case');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget || isDeleting) return;
    try {
      setIsDeleting(true);
      await investigationsApi.delete(deleteTarget.id);
      setInvestigations((current) => current.filter((item) => item.id !== deleteTarget.id));
      setDeleteTarget(null);
      toast.success('Investigation and stored artifacts deleted');
      fetchInvestigations();
      notifyInvestigationsChanged();
    } catch (error) {
      const detail =
        (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail ||
        'Failed to delete investigation';
      toast.error(detail);
    } finally {
      setIsDeleting(false);
    }
  };

  const handleToggleArchive = async (investigation: Investigation) => {
    try {
      setArchivingId(investigation.id);
      if (investigation.status === 'ARCHIVED') {
        await investigationsApi.update(investigation.id, { status: 'ACTIVE' });
        toast.success('Investigation restored to active queue');
      } else {
        await investigationsApi.archive(investigation.id);
        toast.success('Investigation archived');
      }
      fetchInvestigations();
      notifyInvestigationsChanged();
    } catch {
      toast.error(investigation.status === 'ARCHIVED' ? 'Failed to restore investigation' : 'Failed to archive investigation');
    } finally {
      setArchivingId(null);
    }
  };

  const handleLoadDemo = async (scenarioName: string) => {
    try {
      setLoadingScenario(scenarioName);
      const response = await demoApi.loadScenario(scenarioName);
      toast.success(
        response.data?.status
          ? `Demo scenario loaded: ${response.data.total_events} events, ${response.data.total_alerts} alerts`
          : 'Demo scenario loaded successfully'
      );
      fetchInvestigations();
      notifyInvestigationsChanged();
      if (response.data?.investigation_id) navigate(`/investigations/${response.data.investigation_id}`);
    } catch {
      toast.error('Failed to load demo scenario');
    } finally {
      setLoadingScenario(null);
    }
  };

  const filteredInvestigations = investigations.filter((investigation) => {
    const query = searchTerm.toLowerCase();
    const matchesSearch =
      investigation.name.toLowerCase().includes(query) ||
      (investigation.description || '').toLowerCase().includes(query);
    const matchesCategory = filterCategory === 'ALL' || investigation.category.toUpperCase() === filterCategory.toUpperCase();
    const matchesStatus = filterStatus === 'ALL' || investigation.status.toUpperCase() === filterStatus.toUpperCase();
    return matchesSearch && matchesCategory && matchesStatus;
  });

  const summary = useMemo(() => {
    const active = investigations.filter((item) => item.status === 'ACTIVE').length;
    const archived = investigations.filter((item) => item.status === 'ARCHIVED').length;
    const evidence = investigations.reduce((sum, item) => sum + (item.evidence_count ?? 0), 0);
    const events = investigations.reduce((sum, item) => sum + (item.event_count ?? 0), 0);
    return { active, archived, evidence, events };
  }, [investigations]);

  const filtersActive = searchTerm !== '' || filterCategory !== 'ALL' || filterStatus !== 'ALL';
  const clearFilters = () => {
    setSearchTerm('');
    setFilterCategory('ALL');
    setFilterStatus('ALL');
  };

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Workspace / Case registry"
        title="Cases"
        description="Organize forensic incidents, evidence stacks, and audit trails into reviewable case files."
        actions={<Button size="sm" icon={<Plus className="h-3.5 w-3.5" />} onClick={() => setIsModalOpen(true)}>New case</Button>}
        meta={
          <>
            <Badge variant="ACTIVE" dot label={`${summary.active} active`} />
            <span className="font-mono text-[10px] text-vig-text-muted">{summary.evidence} evidence files · {summary.events.toLocaleString()} events</span>
          </>
        }
      />

      <Card className="p-3" hover={false}>
        <div className="grid gap-2.5 lg:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)_minmax(0,1fr)_auto]">
          <Input icon={<Search className="h-3.5 w-3.5" />} placeholder="Search case name, notes, or keywords…" value={searchTerm} onChange={(event) => setSearchTerm(event.target.value)} />
          <Select value={filterCategory} onChange={(event) => setFilterCategory(event.target.value)}>
            <option value="ALL">All threat categories</option>
            {INVESTIGATION_CATEGORIES.map((item) => <option key={item} value={item}>{item}</option>)}
          </Select>
          <Select value={filterStatus} onChange={(event) => setFilterStatus(event.target.value)}>
            <option value="ALL">All statuses</option>
            <option value="ACTIVE">Active</option>
            <option value="ARCHIVED">Archived</option>
            <option value="CLOSED">Closed</option>
          </Select>
          <Button variant="ghost" size="sm" onClick={clearFilters} disabled={!filtersActive} className="h-9">Clear</Button>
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
      ) : filteredInvestigations.length === 0 ? (
        <EmptyState
          icon={<FolderOpen className="h-6 w-6" />}
          title={filtersActive ? 'No cases match these filters' : 'No investigations registered'}
          description={filtersActive ? 'Reset the filters or broaden your search.' : 'Create a case to start collecting evidence and running detections.'}
          actionLabel={filtersActive ? 'Clear filters' : 'Create first case'}
          onAction={filtersActive ? clearFilters : () => setIsModalOpen(true)}
        />
      ) : (
        <Card className="overflow-hidden" hover={false}>
          <div className="flex items-center justify-between border-b border-vig-border px-4 py-3">
            <div>
              <h2 className="text-xs font-semibold text-vig-text-primary">Case registry</h2>
              <p className="mt-0.5 font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">
                Showing {filteredInvestigations.length} of {investigations.length}
              </p>
            </div>
            <Badge variant="ARCHIVED" label={`${summary.archived} archived`} size="sm" />
          </div>
          <Table className="min-w-[980px]">
            <TableHeader>
              <TableRow>
                <TableHead>Case</TableHead>
                <TableHead>Threat category</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Evidence</TableHead>
                <TableHead>Events</TableHead>
                <TableHead>Created</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredInvestigations.map((investigation) => (
                <TableRow key={investigation.id} onClick={() => navigate(`/investigations/${investigation.id}`)} className="cursor-pointer">
                  <TableCell>
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-vig-border bg-vig-bg text-vig-text-muted">
                        <FolderOpen className="h-3.5 w-3.5" strokeWidth={1.7} />
                      </span>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 text-xs font-semibold text-vig-text-primary">
                          <span className="truncate">{investigation.name}</span>
                          <ArrowRight className="h-3 w-3 shrink-0 text-vig-accent opacity-0 transition-opacity group-hover:opacity-100" />
                        </div>
                        {investigation.description && <div className="mt-0.5 line-clamp-1 max-w-md text-[10px] text-vig-text-muted">{investigation.description}</div>}
                      </div>
                    </div>
                  </TableCell>
                  <TableCell><span className="font-mono text-[10px] text-vig-text-secondary">{investigation.category}</span></TableCell>
                  <TableCell><Badge variant={investigation.status} label={investigation.status} size="sm" /></TableCell>
                  <TableCell>
                    <div className="flex items-center gap-1.5 font-mono text-[10px]"><Database className="h-3 w-3 text-vig-info" />{investigation.evidence_count ?? 0}</div>
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center gap-1.5 font-mono text-[10px]"><Clock className="h-3 w-3 text-vig-accent" />{(investigation.event_count ?? 0).toLocaleString()}</div>
                  </TableCell>
                  <TableCell><span className="font-mono text-[10px] text-vig-text-muted">{formatDate(investigation.created_at, 'yyyy-MM-dd')}</span></TableCell>
                  <TableCell className="text-right">
                    <div className="inline-flex items-center gap-1" onClick={(event) => event.stopPropagation()}>
                      <button
                        onClick={() => handleToggleArchive(investigation)}
                        disabled={archivingId === investigation.id}
                        title={investigation.status === 'ARCHIVED' ? 'Restore investigation' : 'Archive investigation'}
                        aria-label={investigation.status === 'ARCHIVED' ? `Restore ${investigation.name}` : `Archive ${investigation.name}`}
                        className="grid h-7 w-7 place-items-center rounded-lg text-vig-text-muted transition-colors hover:bg-vig-surface-alt hover:text-vig-accent disabled:cursor-wait disabled:opacity-40"
                      >
                        {investigation.status === 'ARCHIVED' ? <ArchiveRestore className="h-3.5 w-3.5" /> : <Archive className="h-3.5 w-3.5" />}
                      </button>
                      <button
                        onClick={() => setDeleteTarget(investigation)}
                        title="Delete investigation"
                        aria-label={`Delete ${investigation.name}`}
                        data-testid={`delete-investigation-${investigation.id}`}
                        className="grid h-7 w-7 place-items-center rounded-lg text-vig-text-muted transition-colors hover:bg-vig-danger/10 hover:text-vig-danger"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}

      <section className="border-t border-vig-border pt-6">
        <div className="mb-4 flex flex-wrap items-end justify-between gap-2">
          <div>
            <div className="mono-label">Benchmark data</div>
            <h2 className="mt-1 flex items-center gap-2 text-base font-semibold text-vig-text-primary">
              <ShieldCheck className="h-4 w-4 text-vig-accent" />
              Demo scenarios
            </h2>
            <p className="mt-1 max-w-2xl text-xs text-vig-text-muted">Load synthetic attack logs to demonstrate ingestion, timeline reconstruction, and chain detection.</p>
          </div>
          {demoScenarios.length > 0 && <Badge variant="INFO" label={`${demoScenarios.length} scenarios`} size="sm" />}
        </div>
        {demoScenarios.length === 0 ? (
          <Notice tone="info" title="No demo scenarios exposed">The scenario endpoint returned no datasets. Ingest your own logs or check the backend configuration.</Notice>
        ) : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {demoScenarios.map((scenario) => (
              <Card key={scenario.id} className="flex flex-col p-4" hover>
                <div className="flex items-start justify-between gap-2">
                  <Badge variant="INFO" size="sm" label={scenario.difficulty} />
                  <span className="font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">{scenario.file_count} {scenario.file_count === 1 ? 'file' : 'files'}</span>
                </div>
                <h3 className="mt-3 text-sm font-semibold text-vig-text-primary">{scenario.name}</h3>
                <p className="mt-1.5 flex-1 text-xs leading-relaxed text-vig-text-muted">{scenario.description}</p>
                <div className="mt-3 flex flex-wrap gap-1">
                  {scenario.source_types.slice(0, 4).map((source) => (
                    <span key={source} className="rounded-md border border-vig-border bg-vig-bg/60 px-1.5 py-0.5 font-mono text-[9px] text-vig-text-muted">{source}</span>
                  ))}
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  className="mt-4 w-full"
                  loading={loadingScenario === scenario.id || loadingScenario === scenario.name}
                  icon={<PlayCircle className="h-3.5 w-3.5" />}
                  onClick={() => handleLoadDemo(scenario.id || scenario.name)}
                >
                  Load scenario
                </Button>
              </Card>
            ))}
          </div>
        )}
      </section>

      <Modal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} title="Initialize new forensic investigation" description="A case defines the boundary for evidence, detections, reports, and analyst collaboration.">
        <form onSubmit={handleCreate} className="space-y-4">
          <Input label="Investigation name" placeholder="e.g. CASE-2026-004-APT29-EXFIL" value={name} onChange={(event) => setName(event.target.value)} required autoFocus />
          <Select label="Threat category" value={category} onChange={(event) => setCategory(event.target.value)} options={INVESTIGATION_CATEGORIES.map((item) => ({ value: item, label: item }))} />
          <Textarea label="Case brief" rows={3} placeholder="Specify the initial infection vector, compromised assets, hostnames…" value={description} onChange={(event) => setDescription(event.target.value)} />
          <div className="flex justify-end gap-2 border-t border-vig-border pt-4">
            <Button type="button" variant="secondary" onClick={() => setIsModalOpen(false)}>Cancel</Button>
            <Button type="submit" loading={submitting}>Create investigation</Button>
          </div>
        </form>
      </Modal>

      <Modal isOpen={!!deleteTarget} onClose={() => setDeleteTarget(null)} title="Delete investigation" description="This permanently removes the case and all associated artifacts.">
        <div className="space-y-4">
          <Notice tone="danger" title="This action cannot be undone">
            <span className="font-mono text-vig-text-primary">{deleteTarget?.name}</span> will be deleted along with evidence baselines, normalized events, alerts, and collaboration metadata.
          </Notice>
          <div className="rounded-lg border border-vig-danger/25 bg-vig-danger/[0.04] p-3 font-mono text-[10px] leading-relaxed text-vig-danger">
            Cryptographic baselines and case-scoped records will be purged.
          </div>
          <div className="flex justify-end gap-2 border-t border-vig-border pt-4">
            <Button type="button" variant="secondary" onClick={() => setDeleteTarget(null)}>Cancel</Button>
            <Button type="button" variant="danger" loading={isDeleting} onClick={handleDelete}>Delete case permanently</Button>
          </div>
        </div>
      </Modal>
    </div>
  );
};

export default Investigations;

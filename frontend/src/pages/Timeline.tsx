import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  ArrowUpDown,
  Bookmark,
  Check,
  ChevronDown,
  Code,
  Download,
  Globe,
  MessageSquare,
  Pencil,
  Plus,
  Search,
  Tag,
  Trash2,
  Upload,
  User,
  X,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { investigationsApi, timelineCollaborationApi } from '../services/api';
import type { Event, EventAnnotation, SavedTimelineView } from '../types';
import { Card } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Select } from '../components/ui/Select';
import { Textarea } from '../components/ui/Textarea';
import { Badge } from '../components/ui/Badge';
import { Modal } from '../components/ui/Modal';
import { Drawer } from '../components/ui/Drawer';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';
import { EmptyState } from '../components/ui/EmptyState';
import { PageHeader } from '../components/ui/PageHeader';
import { CaseSelector } from '../components/ui/CaseSelector';
import { Notice } from '../components/ui/Notice';
import { formatDate } from '../utils/formatters';
import { useInvestigations } from '../hooks/useInvestigations';

const severityRail: Record<string, string> = {
  CRITICAL: 'bg-vig-danger',
  HIGH: 'bg-[#ffa36b]',
  MEDIUM: 'bg-vig-warning',
  LOW: 'bg-vig-info',
  INFO: 'bg-vig-accent',
};

export const Timeline: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { investigations, activeInvestigationId, selectActiveInvestigation } = useInvestigations();
  const [selectedInvId, setSelectedInvId] = useState<string>('');
  const [events, setEvents] = useState<Event[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchTerm, setSearchTerm] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [userFilter, setUserFilter] = useState('');
  const [tagFilter, setTagFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [expandedRawIds, setExpandedRawIds] = useState<Record<string, boolean>>({});
  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false);
  const [savedViews, setSavedViews] = useState<SavedTimelineView[]>([]);
  const [selectedSavedView, setSelectedSavedView] = useState('');
  const [isViewModalOpen, setIsViewModalOpen] = useState(false);
  const [viewName, setViewName] = useState('');
  const [collabEvent, setCollabEvent] = useState<Event | null>(null);
  const [collabTags, setCollabTags] = useState<string[]>([]);
  const [annotations, setAnnotations] = useState<EventAnnotation[]>([]);
  const [newTag, setNewTag] = useState('');
  const [newAnnotation, setNewAnnotation] = useState('');
  const [editingAnnotationId, setEditingAnnotationId] = useState<string | null>(null);
  const [editingAnnotationNote, setEditingAnnotationNote] = useState('');
  const [collabLoading, setCollabLoading] = useState(false);

  useEffect(() => {
    const paramId = searchParams.get('investigation_id');
    if (paramId && investigations.some((item) => item.id === paramId)) {
      setSelectedInvId(paramId);
      if (paramId !== activeInvestigationId) selectActiveInvestigation(paramId);
      return;
    }
    setSelectedInvId(activeInvestigationId || '');
  }, [searchParams, investigations, activeInvestigationId, selectActiveInvestigation]);

  const loadTimelineEvents = useCallback(async () => {
    if (!selectedInvId) {
      setEvents([]);
      setTotalPages(1);
      setLoading(false);
      return;
    }
    try {
      setLoading(true);
      const response = await investigationsApi.getTimeline(selectedInvId, {
        search: searchTerm || undefined,
        ip: ipFilter || undefined,
        username: userFilter || undefined,
        tag: tagFilter || undefined,
        severity: severityFilter === 'ALL' ? undefined : severityFilter,
        category: categoryFilter === 'ALL' ? undefined : categoryFilter,
        sort_asc: sortOrder === 'asc',
        page,
        page_size: 50,
      });
      if (response.data && 'events' in response.data) {
        setEvents(response.data.events || []);
        setTotalPages(response.data.total_pages || Math.max(1, Math.ceil((response.data.total || 0) / 50)));
      } else if (Array.isArray(response.data)) {
        setEvents(response.data);
        setTotalPages(1);
      }
    } catch {
      toast.error('Failed to load timeline events');
      setEvents([]);
      setTotalPages(1);
    } finally {
      setLoading(false);
    }
  }, [selectedInvId, searchTerm, ipFilter, userFilter, tagFilter, severityFilter, categoryFilter, sortOrder, page]);

  useEffect(() => {
    loadTimelineEvents();
  }, [loadTimelineEvents]);

  useEffect(() => {
    if (!selectedInvId) {
      setSavedViews([]);
      setSelectedSavedView('');
      return;
    }
    investigationsApi
      .getSavedViews(selectedInvId)
      .then((response) => setSavedViews(Array.isArray(response.data) ? response.data : []))
      .catch(() => toast.error('Failed to load saved views'));
  }, [selectedInvId]);

  const currentFilters = () => ({
    search: searchTerm || undefined,
    ip: ipFilter || undefined,
    username: userFilter || undefined,
    tag: tagFilter || undefined,
    severity: severityFilter === 'ALL' ? undefined : severityFilter,
    category: categoryFilter === 'ALL' ? undefined : categoryFilter,
    sort_asc: sortOrder === 'asc',
  });

  const applySavedView = (viewId: string) => {
    setSelectedSavedView(viewId);
    const view = savedViews.find((item) => item.id === viewId);
    if (!view) return;
    setSearchTerm(view.filters.search || '');
    setIpFilter(view.filters.ip || '');
    setUserFilter(view.filters.username || '');
    setTagFilter(view.filters.tag || '');
    setSeverityFilter(view.filters.severity || 'ALL');
    setCategoryFilter(view.filters.category || 'ALL');
    setSortOrder(view.filters.sort_asc === false ? 'desc' : 'asc');
    setPage(1);
    toast.success(`Applied "${view.name}"`);
  };

  const hasActiveFilters = Boolean(
    searchTerm || ipFilter || userFilter || tagFilter || severityFilter !== 'ALL' || categoryFilter !== 'ALL' || sortOrder !== 'desc'
  );

  const clearFilters = () => {
    setSearchTerm('');
    setIpFilter('');
    setUserFilter('');
    setTagFilter('');
    setSeverityFilter('ALL');
    setCategoryFilter('ALL');
    setSortOrder('desc');
    setSelectedSavedView('');
    setPage(1);
  };

  const saveCurrentView = async () => {
    if (!selectedInvId) {
      toast.error('Select an investigation first');
      return;
    }
    if (!viewName.trim()) {
      toast.error('Enter a name for the view');
      return;
    }
    try {
      const response = await investigationsApi.createSavedView(selectedInvId, {
        name: viewName.trim(),
        filters: currentFilters(),
      });
      setSavedViews((current) => [...current, response.data].sort((a, b) => a.name.localeCompare(b.name)));
      setSelectedSavedView(response.data.id);
      setViewName('');
      setIsViewModalOpen(false);
      toast.success('Timeline view saved');
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      toast.error(detail || 'Failed to save timeline view');
    }
  };

  const deleteSavedView = async () => {
    if (!selectedSavedView) return;
    try {
      await investigationsApi.deleteSavedView(selectedSavedView);
      setSavedViews((current) => current.filter((view) => view.id !== selectedSavedView));
      setSelectedSavedView('');
      toast.success('Saved view removed');
    } catch {
      toast.error('Failed to remove saved view');
    }
  };

  const updateCurrentView = async () => {
    if (!selectedSavedView) return;
    try {
      const response = await investigationsApi.updateSavedView(selectedSavedView, { filters: currentFilters() });
      setSavedViews((current) => current.map((view) => (view.id === response.data.id ? response.data : view)));
      toast.success('Saved view updated with current filters');
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      toast.error(detail || 'Failed to update saved view');
    }
  };

  const exportTimeline = (format: 'csv' | 'jsonl') => {
    if (!selectedInvId) {
      toast.error('Select an investigation first');
      return;
    }
    const url = investigationsApi.getTimelineExportUrl(selectedInvId, format, currentFilters());
    const link = document.createElement('a');
    link.href = url;
    link.rel = 'noopener';
    document.body.appendChild(link);
    link.click();
    link.remove();
    toast.success(`Exporting ${format.toUpperCase()} timeline`);
  };

  const openCollaboration = async (event: Event) => {
    setCollabEvent(event);
    setNewTag('');
    setNewAnnotation('');
    setEditingAnnotationId(null);
    setEditingAnnotationNote('');
    setCollabLoading(true);
    try {
      const [tagResponse, annotationResponse] = await Promise.all([
        timelineCollaborationApi.listTags(event.investigation_id, event.id),
        timelineCollaborationApi.listAnnotations(event.id),
      ]);
      setCollabTags(tagResponse.data.map((row) => row.tag));
      setAnnotations(annotationResponse.data);
    } catch {
      toast.error('Failed to load triage notes');
      setCollabTags(event.tags || []);
      setAnnotations([]);
    } finally {
      setCollabLoading(false);
    }
  };

  const refreshCollaboration = async (event: Event) => {
    const [tagResponse, annotationResponse] = await Promise.all([
      timelineCollaborationApi.listTags(event.investigation_id, event.id),
      timelineCollaborationApi.listAnnotations(event.id),
    ]);
    setCollabTags(tagResponse.data.map((row) => row.tag));
    setAnnotations(annotationResponse.data);
    await loadTimelineEvents();
  };

  const addCollabTag = async () => {
    if (!collabEvent || !newTag.trim()) return;
    try {
      await timelineCollaborationApi.addTag(collabEvent.id, newTag.trim());
      setNewTag('');
      await refreshCollaboration(collabEvent);
      toast.success('Tag added');
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      toast.error(detail || 'Failed to add tag');
    }
  };

  const removeCollabTag = async (tag: string) => {
    if (!collabEvent) return;
    try {
      await timelineCollaborationApi.removeTag(collabEvent.id, tag);
      await refreshCollaboration(collabEvent);
      toast.success('Tag removed');
    } catch {
      toast.error('Failed to remove tag');
    }
  };

  const addCollabAnnotation = async () => {
    if (!collabEvent || !newAnnotation.trim()) return;
    try {
      await timelineCollaborationApi.addAnnotation(collabEvent.id, newAnnotation.trim());
      setNewAnnotation('');
      await refreshCollaboration(collabEvent);
      toast.success('Triage note added');
    } catch {
      toast.error('Failed to add triage note');
    }
  };

  const startEditingAnnotation = (annotation: EventAnnotation) => {
    setEditingAnnotationId(annotation.id);
    setEditingAnnotationNote(annotation.note);
  };

  const cancelEditingAnnotation = () => {
    setEditingAnnotationId(null);
    setEditingAnnotationNote('');
  };

  const saveEditedAnnotation = async () => {
    if (!collabEvent || !editingAnnotationId || !editingAnnotationNote.trim()) return;
    try {
      await timelineCollaborationApi.updateAnnotation(editingAnnotationId, editingAnnotationNote.trim());
      cancelEditingAnnotation();
      await refreshCollaboration(collabEvent);
      toast.success('Triage note updated');
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      toast.error(detail || 'Failed to update triage note');
    }
  };

  const removeCollabAnnotation = async (annotationId: string) => {
    if (!collabEvent) return;
    try {
      await timelineCollaborationApi.deleteAnnotation(annotationId);
      await refreshCollaboration(collabEvent);
      toast.success('Triage note removed');
    } catch {
      toast.error('Failed to remove triage note');
    }
  };

  const closeCollaboration = () => {
    setCollabEvent(null);
    setEditingAnnotationId(null);
    setEditingAnnotationNote('');
  };

  const toggleRaw = (id: string) => {
    setExpandedRawIds((current) => ({ ...current, [id]: !current[id] }));
  };

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Investigate / Chronological stream"
        title="Timeline"
        description="Normalized UTC events reconstructed across every source, with analyst tags and notes kept separate from sealed evidence."
        actions={
          <>
            <Button variant="secondary" size="sm" icon={<Bookmark className="h-3.5 w-3.5" />} onClick={() => setIsViewModalOpen(true)}>Save view</Button>
            <Button variant="secondary" size="sm" icon={<Download className="h-3.5 w-3.5" />} onClick={() => exportTimeline('csv')}>CSV</Button>
            <Button variant="secondary" size="sm" icon={<Download className="h-3.5 w-3.5" />} onClick={() => exportTimeline('jsonl')}>JSONL</Button>
            <Button variant="outline" size="sm" icon={<Upload className="h-3.5 w-3.5" />} onClick={() => navigate(`/ingestion?investigation_id=${selectedInvId}&from=timeline`)}>Import</Button>
          </>
        }
        meta={
          <>
            <Badge variant="INFO" dot label={`${events.length} on page`} />
            <span className="font-mono text-[10px] text-vig-text-muted">Page {page} of {totalPages} · 50 events/page</span>
          </>
        }
      />

        <div className="grid gap-3 lg:grid-cols-[minmax(0,260px)_minmax(0,1fr)]">
        <CaseSelector
          investigations={investigations}
          value={selectedInvId}
          onChange={(id) => {
            setSelectedInvId(id);
            selectActiveInvestigation(id);
            setPage(1);
          }}
          label="Active case context"
        />
        <Card className="p-3" hover={false}>
          <div className="flex items-start justify-between gap-3 mb-2.5">
            <div className="min-w-0 flex-1">
              <Input icon={<Search className="h-3.5 w-3.5" />} placeholder="Search description, payload, or keyword…" value={searchTerm} onChange={(event) => { setSearchTerm(event.target.value); setPage(1); }} className="w-full" />
            </div>
            <div className="shrink-0 flex items-center gap-1.5">
              <Button size="sm" variant="ghost" icon={<X className="h-3 w-3" />} onClick={clearFilters} disabled={!hasActiveFilters} title="Clear filters">{hasActiveFilters ? 'Clear' : 'Clear filters'}</Button>
              <button type="button" onClick={() => setShowAdvancedFilters(!showAdvancedFilters)} className={`grid h-8 w-8 place-items-center rounded-lg border border-vig-border transition-colors ${showAdvancedFilters ? 'border-vig-accent bg-vig-accent/10 text-vig-accent' : 'text-vig-text-muted hover:bg-vig-surface-alt hover:text-vig-text-primary'}`} title="Show advanced filters">
                <ChevronDown className={`h-4 w-4 transition-transform duration-200 ${showAdvancedFilters ? 'rotate-180' : ''}`} />
              </button>
            </div>
          </div>
          {showAdvancedFilters && (
            <div className="space-y-2.5">
              <div className="grid gap-2.5 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)] md:grid-cols-4">
                <Input icon={<Globe className="h-3.5 w-3.5" />} placeholder="IP address" value={ipFilter} onChange={(event) => { setIpFilter(event.target.value); setPage(1); }} />
                <Input icon={<User className="h-3.5 w-3.5" />} placeholder="Username" value={userFilter} onChange={(event) => { setUserFilter(event.target.value); setPage(1); }} />
                <Input icon={<Tag className="h-3.5 w-3.5" />} placeholder="Analyst tag" value={tagFilter} onChange={(event) => { setTagFilter(event.target.value); setPage(1); }} />
                <Select label="Severity" value={severityFilter} onChange={(event) => { setSeverityFilter(event.target.value); setPage(1); }} className="w-full">
                  <option value="ALL">All severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                  <option value="INFO">Info</option>
                </Select>
              </div>
              <div className="grid gap-2.5 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)] md:grid-cols-4">
                <Select label="Event type" value={categoryFilter} onChange={(event) => { setCategoryFilter(event.target.value); setPage(1); }} className="w-full">
                  <option value="ALL">All event types</option>
                  <option value="LOGIN_FAILURE">Failed login</option>
                  <option value="LOGIN_SUCCESS">Successful login</option>
                  <option value="NETWORK_CONNECTION">Network connection</option>
                  <option value="SSH_CONNECTION">SSH connection</option>
                  <option value="PRIVILEGE_CHANGE">Privilege change</option>
                  <option value="FILE_ACCESS">File access</option>
                  <option value="ACCOUNT_CHANGE">Account change</option>
                  <option value="APPLICATION_ERROR">Application error</option>
                  <option value="HTTP_REQUEST">HTTP request</option>
                  <option value="SYSTEM_EVENT">System event</option>
                  <option value="UNCATEGORIZED">Uncategorized</option>
                </Select>
                <Select label="Saved views" value={selectedSavedView} onChange={(event) => applySavedView(event.target.value)} className="w-full">
                  <option value="">Saved views</option>
                  {savedViews.map((view) => <option key={view.id} value={view.id}>{view.name}</option>)}
                </Select>
                <div className="flex items-end gap-2">
                  <Button size="sm" variant="ghost" icon={<ArrowUpDown className="h-3 w-3" />} onClick={() => setSortOrder(sortOrder === 'desc' ? 'asc' : 'desc')} title="Toggle sort">{sortOrder === 'desc' ? 'Newest' : 'Oldest'}</Button>
                  {selectedSavedView && <Button size="sm" variant="ghost" icon={<Check className="h-3 w-3" />} onClick={updateCurrentView} title="Update saved view">Update</Button>}
                  {selectedSavedView && <Button size="sm" variant="ghost" icon={<Trash2 className="h-3 w-3" />} onClick={deleteSavedView} title="Remove saved view">Remove</Button>}
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>

      <Notice tone="info" title="Collaboration stays separate from evidence">
        Tags and notes are additive analyst metadata. They never rewrite parsed events or sealed raw evidence, and exports preserve them as columns without reattaching them on import.
      </Notice>

      {loading ? (
        <LoadingSpinner label="Reconstructing chronological events…" />
      ) : events.length === 0 ? (
        <EmptyState
          icon={<MessageSquare className="h-6 w-6" />}
          title="No timeline events recorded"
          description={!selectedInvId ? 'Select an active investigation to inspect its chronological timeline.' : 'No normalized events match the current filters, or logs have not been ingested yet.'}
          actionLabel={!selectedInvId ? undefined : 'Clear filters'}
          onAction={!selectedInvId ? undefined : clearFilters}
        />
      ) : (
        <div className="space-y-2">
          {events.map((event) => {
            const isExpanded = !!expandedRawIds[event.id];
            const rail = severityRail[event.severity?.toUpperCase()] || severityRail.INFO;
            return (
              <article key={event.id} className="group relative overflow-hidden rounded-xl border border-vig-border bg-vig-surface/70 transition-colors hover:border-vig-border-strong">
                <span className={`absolute inset-y-0 left-0 w-0.5 ${rail}`} />
                <div className="px-4 py-3.5 pl-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <time className="font-mono text-[11px] font-medium text-vig-text-primary">{formatDate(event.normalized_timestamp || event.original_timestamp)}</time>
                        {event.original_timestamp && event.normalized_timestamp && <span className="font-mono text-[9px] text-vig-text-muted">raw {event.original_timestamp}</span>}
                        <Badge variant={event.severity} size="sm" label={event.severity} />
                        <Badge variant="DEFAULT" size="sm" label={event.event_category} />
                        {event.source_system && <span className="rounded-md border border-vig-border bg-vig-bg/60 px-1.5 py-0.5 font-mono text-[9px] text-vig-text-muted">{event.source_system}</span>}
                      </div>
                      <p className="mt-2 max-w-4xl text-xs leading-relaxed text-vig-text-secondary">{event.description}</p>
                    </div>
                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      {event.username && <span className="inline-flex items-center gap-1 font-mono text-[10px] text-vig-success"><User className="h-3 w-3" />{event.username}</span>}
                      {event.source_ip && <span className="inline-flex items-center gap-1 font-mono text-[10px] text-vig-info"><Globe className="h-3 w-3" />{event.source_ip}{event.dest_ip ? ` → ${event.dest_ip}` : ''}</span>}
                    </div>
                  </div>

                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {(event.tags || []).map((tag) => (
                        <span key={`${event.id}-${tag}`} className="inline-flex items-center gap-1 rounded-md border border-vig-accent/20 bg-vig-accent/[0.06] px-1.5 py-0.5 font-mono text-[9px] text-vig-accent">
                          <Tag className="h-2.5 w-2.5" />{tag}
                        </span>
                      ))}
                      {(event.annotation_count || 0) > 0 && (
                        <span className="inline-flex items-center gap-1 rounded-md border border-vig-warning/20 bg-vig-warning/[0.06] px-1.5 py-0.5 font-mono text-[9px] text-vig-warning">
                          <MessageSquare className="h-2.5 w-2.5" />{event.annotation_count} notes
                        </span>
                      )}
                      <span className="font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">TS {event.timestamp_status}</span>
                    </div>
                    <div className="flex items-center gap-1">
                      <Button size="sm" variant="secondary" icon={<MessageSquare className="h-3.5 w-3.5" />} onClick={() => openCollaboration(event)}>Triage</Button>
                      <Button size="sm" variant="ghost" icon={<Code className="h-3.5 w-3.5" />} onClick={() => toggleRaw(event.id)}>
                        {isExpanded ? 'Hide raw' : 'Raw'}
                      </Button>
                    </div>
                  </div>

                  {isExpanded && (
                    <pre className="mt-3 max-h-80 overflow-auto rounded-lg border border-vig-border bg-vig-bg/80 p-3 font-mono text-[10px] leading-relaxed text-vig-text-secondary whitespace-pre-wrap select-all">
                      {event.raw_record}
                    </pre>
                  )}
                </div>
              </article>
            );
          })}

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-vig-border pt-4 font-mono text-[10px] text-vig-text-muted">
            <span>Showing page {page} of {totalPages}</span>
            <div className="flex items-center gap-2">
              <Button size="sm" variant="secondary" disabled={page <= 1} onClick={() => setPage((current) => Math.max(1, current - 1))}>Previous</Button>
              <Button size="sm" variant="secondary" disabled={page >= totalPages} onClick={() => setPage((current) => current + 1)}>Next</Button>
            </div>
          </div>
        </div>
      )}

      <Modal isOpen={isViewModalOpen} onClose={() => setIsViewModalOpen(false)} title="Save timeline view" description="Store the current filters as a reusable analyst view.">
        <div className="space-y-4">
          <Input label="View name" value={viewName} onChange={(event) => setViewName(event.target.value)} placeholder="e.g. High severity authentication failures" autoFocus />
          <p className="text-xs text-vig-text-muted">Saves search, IP, user, tag, severity, category, and sort filters for this investigation.</p>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setIsViewModalOpen(false)}>Cancel</Button>
            <Button icon={<Bookmark className="h-3.5 w-3.5" />} onClick={saveCurrentView}>Save view</Button>
          </div>
        </div>
      </Modal>

      <Drawer
        isOpen={Boolean(collabEvent)}
        onClose={closeCollaboration}
        title="Event triage"
        description="Tags and notes are analyst metadata; the raw evidence record remains untouched."
        width="lg"
      >
        {collabEvent && (
          <div className="space-y-5">
            <div className="rounded-xl border border-vig-border bg-vig-bg/50 p-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[11px] text-vig-accent">{formatDate(collabEvent.normalized_timestamp || collabEvent.original_timestamp)}</span>
                <Badge variant={collabEvent.severity} size="sm" label={collabEvent.severity} />
                <Badge variant="DEFAULT" size="sm" label={collabEvent.event_category} />
                {collabEvent.source_system && <span className="font-mono text-[9px] text-vig-text-muted">{collabEvent.source_system}</span>}
              </div>
              <p className="mt-2 text-xs leading-relaxed text-vig-text-primary">{collabEvent.description}</p>
            </div>

            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="flex items-center gap-2 text-xs font-semibold text-vig-text-primary"><Tag className="h-3.5 w-3.5 text-vig-accent" />Tags</h4>
                <span className="font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">{collabTags.length} applied</span>
              </div>
              {collabLoading ? (
                <p className="text-xs text-vig-text-muted">Loading collaboration data…</p>
              ) : collabTags.length === 0 ? (
                <p className="text-xs text-vig-text-muted">No tags yet. Add one to mark this event for review.</p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {collabTags.map((tag) => (
                    <span key={tag} className="inline-flex items-center gap-1 rounded-md border border-vig-accent/25 bg-vig-accent/[0.07] px-2 py-1 font-mono text-[10px] text-vig-accent">
                      {tag}
                      <button onClick={() => removeCollabTag(tag)} className="rounded p-0.5 text-vig-accent/70 hover:bg-vig-accent/15 hover:text-vig-accent" title={`Remove ${tag}`}><X className="h-2.5 w-2.5" /></button>
                    </span>
                  ))}
                </div>
              )}
              <div className="flex items-end gap-2">
                <Input value={newTag} onChange={(event) => setNewTag(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); addCollabTag(); } }} placeholder="Add tag (letters, numbers, _ : -)" />
                <Button icon={<Plus className="h-3.5 w-3.5" />} onClick={addCollabTag} disabled={!newTag.trim()}>Add</Button>
              </div>
            </section>

            <section className="space-y-3 border-t border-vig-border pt-4">
              <div className="flex items-center justify-between">
                <h4 className="flex items-center gap-2 text-xs font-semibold text-vig-text-primary"><MessageSquare className="h-3.5 w-3.5 text-vig-warning" />Analyst notes</h4>
                <span className="font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">{annotations.length} note(s)</span>
              </div>
              {annotations.length === 0 ? (
                <p className="text-xs text-vig-text-muted">No notes yet. Record what you verified and why it matters.</p>
              ) : (
                <div className="space-y-2">
                  {annotations.map((annotation) => (
                    <div key={annotation.id} className="rounded-lg border border-vig-border bg-vig-surface-alt/55 p-3">
                      {editingAnnotationId === annotation.id ? (
                        <div className="space-y-2">
                          <Textarea value={editingAnnotationNote} onChange={(event) => setEditingAnnotationNote(event.target.value)} rows={3} />
                          <div className="flex justify-end gap-2">
                            <Button size="sm" variant="secondary" icon={<X className="h-3.5 w-3.5" />} onClick={cancelEditingAnnotation}>Cancel</Button>
                            <Button size="sm" icon={<Check className="h-3.5 w-3.5" />} onClick={saveEditedAnnotation} disabled={!editingAnnotationNote.trim()}>Save</Button>
                          </div>
                        </div>
                      ) : (
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <p className="whitespace-pre-wrap text-xs leading-relaxed text-vig-text-primary">{annotation.note}</p>
                            <p className="mt-2 font-mono text-[9px] uppercase tracking-wider text-vig-text-muted">{annotation.created_by} · {formatDate(annotation.created_at)}</p>
                          </div>
                          <div className="flex shrink-0 items-center gap-1">
                            <button onClick={() => startEditingAnnotation(annotation)} className="grid h-7 w-7 place-items-center rounded-lg text-vig-text-muted hover:bg-vig-accent/10 hover:text-vig-accent" title="Edit note"><Pencil className="h-3 w-3" /></button>
                            <button onClick={() => removeCollabAnnotation(annotation.id)} className="grid h-7 w-7 place-items-center rounded-lg text-vig-text-muted hover:bg-vig-danger/10 hover:text-vig-danger" title="Delete note"><Trash2 className="h-3 w-3" /></button>
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
              <Textarea value={newAnnotation} onChange={(event) => setNewAnnotation(event.target.value)} placeholder="Add an analyst note. Raw evidence is never modified." rows={3} />
              <div className="flex justify-end">
                <Button icon={<Plus className="h-3.5 w-3.5" />} onClick={addCollabAnnotation} disabled={!newAnnotation.trim()}>Add note</Button>
              </div>
            </section>
          </div>
        )}
      </Drawer>
    </div>
  );
};

export default Timeline;

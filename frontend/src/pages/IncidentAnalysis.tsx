import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  AlertTriangle,
  ChevronRight,
  FileSearch,
  Globe,
  Layers,
  Play,
  Search,
  ShieldAlert,
  User,
  X,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { investigationsApi } from '../services/api';
import type { DetectionAlert, Event } from '../types';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { Input } from '../components/ui/Input';
import { Select } from '../components/ui/Select';
import { Modal } from '../components/ui/Modal';
import { Notice } from '../components/ui/Notice';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';
import { EmptyState } from '../components/ui/EmptyState';
import { PageHeader } from '../components/ui/PageHeader';
import { Stat } from '../components/ui/Stat';
import { CaseSelector } from '../components/ui/CaseSelector';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/ui/Table';
import { formatDate } from '../utils/formatters';
import { useInvestigations } from '../hooks/useInvestigations';

type AlertView = 'all' | 'rule' | 'ml';

export const IncidentAnalysis: React.FC = () => {
  const { investigations, activeInvestigationId, selectActiveInvestigation } = useInvestigations();
  const selectedInvId = activeInvestigationId;
  const [alerts, setAlerts] = useState<DetectionAlert[]>([]);
  const [ruleAlerts, setRuleAlerts] = useState<DetectionAlert[]>([]);
  const [mlAlerts, setMlAlerts] = useState<DetectionAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [alertView, setAlertView] = useState<AlertView>('all');

  const [selectedAlert, setSelectedAlert] = useState<DetectionAlert | null>(null);
  const [relatedEvents, setRelatedEvents] = useState<Event[]>([]);
  const [loadingEvents, setLoadingEvents] = useState(false);

  const loadAlerts = useCallback(async () => {
    if (!selectedInvId) {
      setAlerts([]);
      setRuleAlerts([]);
      setMlAlerts([]);
      setLoading(false);
      return;
    }
    try {
      setLoading(true);
      const [allRes, ruleRes, mlRes] = await Promise.all([
        investigationsApi.getAlerts(selectedInvId),
        investigationsApi.getRuleAlerts(selectedInvId),
        investigationsApi.getMLAlerts(selectedInvId),
      ]);
      setAlerts(Array.isArray(allRes.data) ? allRes.data : []);
      setRuleAlerts(Array.isArray(ruleRes.data) ? ruleRes.data : []);
      setMlAlerts(Array.isArray(mlRes.data) ? mlRes.data : []);
    } catch {
      toast.error('Failed to load detection alerts');
      setAlerts([]);
      setRuleAlerts([]);
      setMlAlerts([]);
    } finally {
      setLoading(false);
    }
  }, [selectedInvId]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleRunAnalysis = async () => {
    if (!selectedInvId) return;
    try {
      setAnalyzing(true);
      const res = await investigationsApi.analyze(selectedInvId);
      toast.success(res.data?.message || 'Correlation engine finished analysis');
      loadAlerts();
    } catch {
      toast.error('Automated incident analysis failed');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleViewRelatedEvents = async (alert: DetectionAlert) => {
    setSelectedAlert(alert);
    setLoadingEvents(true);
    try {
      const res = await investigationsApi.getEvents(alert.investigation_id, { page_size: 200 });
      let allEvs: Event[] = [];
      if (res.data && 'events' in res.data) {
        allEvs = res.data.events;
      } else if (Array.isArray(res.data)) {
        allEvs = res.data;
      }

      if (alert.event_ids && alert.event_ids.length > 0) {
        const matched = allEvs.filter((e) => alert.event_ids.includes(e.id));
        setRelatedEvents(matched.length > 0 ? matched : allEvs.slice(0, 10));
      } else {
        setRelatedEvents(allEvs.slice(0, 10));
      }
    } catch {
      toast.error('Failed to load related event telemetry');
      setRelatedEvents([]);
    } finally {
      setLoadingEvents(false);
    }
  };

  const currentAlerts = useMemo(() => {
    switch (alertView) {
      case 'rule': return ruleAlerts;
      case 'ml': return mlAlerts;
      default: return alerts;
    }
  }, [alerts, ruleAlerts, mlAlerts, alertView]);

  const filteredAlerts = useMemo(() => {
    const query = searchTerm.toLowerCase();
    return currentAlerts.filter((alert) => {
      const matchesSeverity = severityFilter === 'ALL' || alert.severity === severityFilter;
      const matchesSearch =
        !query ||
        alert.detector_name.toLowerCase().includes(query) ||
        alert.explanation.toLowerCase().includes(query) ||
        alert.alert_type.toLowerCase().includes(query) ||
        alert.ip_addresses?.some((ip) => ip.toLowerCase().includes(query)) ||
        alert.usernames?.some((user) => user.toLowerCase().includes(query));
      return matchesSeverity && matchesSearch;
    });
  }, [currentAlerts, searchTerm, severityFilter]);

  const linkedEventCount = currentAlerts.reduce((sum, alert) => sum + (alert.event_ids?.length ?? 0), 0);
  const hasFilters = Boolean(searchTerm) || severityFilter !== 'ALL';

  const ruleCount = ruleAlerts.length;
  const mlCount = mlAlerts.length;

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Analysis / Detection chains"
        title="Detections"
        description="Correlate normalized events into explainable, multi-stage attack chains and inspect the telemetry behind each finding."
        actions={
          <>
            <CaseSelector investigations={investigations} value={selectedInvId || ''} onChange={selectActiveInvestigation} label="Case" className="w-full sm:w-72" />
            <Button loading={analyzing} size="sm" icon={<Play className="h-3.5 w-3.5" />} onClick={handleRunAnalysis}>Run analysis</Button>
          </>
        }
        meta={
          <>
            <Badge variant={currentAlerts.length > 0 ? 'HIGH' : 'PENDING'} size="sm" label={`${currentAlerts.length} detection chain(s)`} dot />
            <span className="font-mono text-[10px] text-vig-text-muted">{linkedEventCount} supporting event link(s)</span>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <Stat label="Detection chains" value={currentAlerts.length} icon={<Layers className="h-4 w-4" />} tone="accent" detail="Active findings" />
        <Stat label="Rule-based" value={ruleCount} icon={<ShieldAlert className="h-4 w-4" />} tone="info" detail="Deterministic rules" />
        <Stat label="ML chains" value={mlCount} icon={<Layers className="h-4 w-4" />} tone="accent" detail="Temporal model findings" />
        <Stat label="Linked events" value={linkedEventCount.toLocaleString()} icon={<FileSearch className="h-4 w-4" />} tone="info" detail="Evidence behind findings" />
      </div>

      <div className="flex flex-col gap-2 rounded-xl border border-vig-border bg-vig-surface/55 p-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="grid w-full gap-2 sm:grid-cols-[minmax(0,1fr)_160px_160px]">
          <Input icon={<Search className="h-3.5 w-3.5" />} placeholder="Filter detector, explanation, IP, or user…" value={searchTerm} onChange={(e) => setSearchTerm(e.target.value)} />
          <Select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} className="w-full">
            <option value="ALL">All severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFO">Info</option>
          </Select>
          <Select value={alertView} onChange={(e) => setAlertView(e.target.value as AlertView)} className="w-full">
            <option value="all">All findings</option>
            <option value="rule">Rule-based only</option>
            <option value="ml">ML chains only</option>
          </Select>
        </div>
        <div className="flex items-center gap-2">
          <span className="font-mono text-[10px] text-vig-text-muted">{filteredAlerts.length} shown</span>
          {hasFilters && <Button size="sm" variant="ghost" icon={<X className="h-3.5 w-3.5" />} onClick={() => { setSearchTerm(''); setSeverityFilter('ALL'); }}>Clear</Button>}
        </div>
      </div>

      {loading ? (
        <LoadingSpinner label="Scoring temporal event chains…" />
      ) : currentAlerts.length === 0 ? (
        <EmptyState
          icon={<AlertTriangle className="h-6 w-6" />}
          title="No alerts detected"
          description="No suspicious attack patterns have been correlated for this investigation yet. Run the analysis engine to evaluate log telemetry."
          actionLabel="Run threat correlation"
          onAction={handleRunAnalysis}
        />
      ) : filteredAlerts.length === 0 ? (
        <EmptyState
          icon={<Search className="h-6 w-6" />}
          title="No alerts match the filters"
          description="Adjust the detector, IP, user, or severity filter to see more findings."
          actionLabel="Clear filters"
          onAction={() => { setSearchTerm(''); setSeverityFilter('ALL'); }}
        />
      ) : (
        <div className="space-y-3">
          {filteredAlerts.map((alert) => (
            <Card key={alert.id} className="p-0" hover={false}>
              <div className="flex">
                <span className={`w-1 shrink-0 rounded-l-xl ${alert.severity === 'CRITICAL' ? 'bg-vig-danger' : alert.severity === 'HIGH' ? 'bg-vig-warning' : alert.severity === 'MEDIUM' ? 'bg-vig-info' : 'bg-vig-border-strong'}`} />
                <div className="min-w-0 flex-1 p-4">
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                    <div className="flex min-w-0 items-start gap-2.5">
                      <span className={`mt-0.5 grid h-8 w-8 shrink-0 place-items-center rounded-lg ${alert.severity === 'CRITICAL' ? 'bg-vig-danger/10 text-vig-danger' : 'bg-vig-warning/10 text-vig-warning'}`}><AlertTriangle className="h-3.5 w-3.5" /></span>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <h3 className="text-sm font-semibold text-vig-text-primary">{alert.detector_name}</h3>
                          <Badge variant={alert.severity} size="sm" label={alert.severity} dot />
                          <Badge variant="DEFAULT" size="sm" label={alert.alert_type} />
                        </div>
                        <p className="mt-1.5 max-w-4xl text-xs leading-relaxed text-vig-text-secondary">{alert.explanation}</p>
                      </div>
                    </div>
                    <span className="shrink-0 font-mono text-[9px] text-vig-text-muted">{formatDate(alert.created_at, 'yyyy-MM-dd HH:mm:ss')}</span>
                  </div>

                  <div className="mt-3 flex flex-col gap-3 border-t border-vig-border pt-3 lg:flex-row lg:items-center lg:justify-between">
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 font-mono text-[10px]">
                      <span className="flex items-center gap-1.5"><Globe className="h-3 w-3 text-vig-text-muted" /><span className="text-vig-text-muted">IPs</span><span className="max-w-[220px] truncate text-vig-info">{alert.ip_addresses?.length ? alert.ip_addresses.join(', ') : 'N/A'}</span></span>
                      <span className="flex items-center gap-1.5"><User className="h-3 w-3 text-vig-text-muted" /><span className="text-vig-text-muted">Users</span><span className="max-w-[200px] truncate text-vig-success">{alert.usernames?.length ? alert.usernames.join(', ') : 'N/A'}</span></span>
                      <span className="flex items-center gap-1.5"><Layers className="h-3 w-3 text-vig-text-muted" /><span className="text-vig-text-muted">Events</span><span className="text-vig-warning">{alert.event_count ?? alert.event_ids?.length ?? 0}</span></span>
                      <span className="flex items-center gap-1.5"><span className="text-vig-text-muted">Sources</span><span className="text-vig-info">{alert.source_count ?? 0}</span></span>
                      <span className="flex items-center gap-1.5"><span className="text-vig-text-muted">Duration</span><span className="text-vig-success">{alert.duration_seconds != null ? `${Math.round(alert.duration_seconds)}s` : 'N/A'}</span></span>
                      {alert.evidence_quality && <Badge variant={alert.evidence_quality === 'HIGH' ? 'MATCH' : 'MEDIUM'} size="sm" label={`Evidence: ${alert.evidence_quality}`} />}
                      <span className="flex items-center gap-1.5">
                        <span className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-mono ${alert.alert_type.startsWith('RULE_') ? 'bg-vig-info/10 text-vig-info' : 'bg-vig-accent/10 text-vig-accent'}`}>
                          {alert.alert_type.startsWith('RULE_') ? 'Rule' : 'ML'}
                        </span>
                      </span>
                    </div>
                    <Button size="sm" variant="outline" icon={<FileSearch className="h-3.5 w-3.5" />} onClick={() => handleViewRelatedEvents(alert)}>Supporting events<ChevronRight className="h-3 w-3" /></Button>
                  </div>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      <Modal isOpen={Boolean(selectedAlert)} onClose={() => setSelectedAlert(null)} title={selectedAlert?.detector_name || 'Supporting events'} description="Individual normalized events linked to this detection chain." maxWidth="4xl">
        <div className="space-y-4">
          {selectedAlert && (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={selectedAlert.severity} size="sm" label={selectedAlert.severity} dot />
                <Badge variant="DEFAULT" size="sm" label={selectedAlert.alert_type} />
                <span className="font-mono text-[9px] text-vig-text-muted">{formatDate(selectedAlert.created_at)}</span>
                <span className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-mono ${selectedAlert.alert_type.startsWith('RULE_') ? 'bg-vig-info/10 text-vig-info' : 'bg-vig-accent/10 text-vig-accent'}`}>
                  {selectedAlert.alert_type.startsWith('RULE_') ? 'Rule-based' : 'ML chain'}
                </span>
              </div>
              <Notice tone="warning" title="Model explanation">{selectedAlert.explanation}</Notice>
            </>
          )}

          {loadingEvents ? (
            <LoadingSpinner label="Extracting related timeline events…" />
          ) : relatedEvents.length === 0 ? (
            <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-6 text-center font-mono text-[10px] text-vig-text-muted">No matching individual event records were found.</div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Timestamp</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead>System</TableHead>
                  <TableHead>User / IP</TableHead>
                  <TableHead>Description</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {relatedEvents.map((event) => (
                  <TableRow key={event.id}>
                    <TableCell className="whitespace-nowrap font-mono text-[9px] text-vig-info">{formatDate(event.normalized_timestamp || event.original_timestamp)}</TableCell>
                    <TableCell><Badge variant={event.severity} size="sm" label={event.severity} /></TableCell>
                    <TableCell className="max-w-[150px] truncate font-mono text-[10px] text-vig-text-secondary">{event.source_system}</TableCell>
                    <TableCell className="max-w-[140px] truncate font-mono text-[10px] text-vig-text-secondary">{event.username || event.source_ip || '—'}</TableCell>
                    <TableCell className="max-w-sm truncate text-[11px] text-vig-text-secondary">{event.description}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}

          <div className="flex justify-end border-t border-vig-border pt-3">
            <Button variant="secondary" onClick={() => setSelectedAlert(null)}>Close</Button>
          </div>
        </div>
      </Modal>
    </div>
  );
};

export default IncidentAnalysis;
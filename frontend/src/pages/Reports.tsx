import React, { useState, useEffect, useCallback } from 'react';
import {
  Download,
  FileCheck2,
  FileCode,
  FileSpreadsheet,
  FileText,
  HardDrive,
  Eye,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { investigationsApi, getBackendRootUrl } from '../services/api';
import type { ReportItem, ReportPreviewResponse, ReportType } from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';
import { EmptyState } from '../components/ui/EmptyState';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Stat } from '../components/ui/Stat';
import { CaseSelector } from '../components/ui/CaseSelector';
import { Select } from '../components/ui/Select';
import { Textarea } from '../components/ui/Textarea';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '../components/ui/Table';
import { formatBytes, formatDate } from '../utils/formatters';
import { useInvestigations } from '../hooks/useInvestigations';

type ReportFormat = 'PDF' | 'CSV' | 'JSON';

const REPORT_FORMATS: Array<{
  value: ReportFormat;
  title: string;
  description: string;
  icon: React.ReactNode;
  tone: string;
}> = [
  {
    value: 'PDF',
    title: 'Forensic report',
    description: 'Full incident-response deliverable with cover, findings, evidence manifest, and appendices.',
    icon: <FileText className="h-4 w-4" />,
    tone: 'text-vig-danger bg-vig-danger/10 border-vig-danger/25',
  },
  {
    value: 'CSV',
    title: 'Timeline export',
    description: 'Tabular time-series telemetry for spreadsheet review and independent analysis.',
    icon: <FileSpreadsheet className="h-4 w-4" />,
    tone: 'text-vig-success bg-vig-success/10 border-vig-success/25',
  },
  {
    value: 'JSON',
    title: 'Structured package',
    description: 'Machine-readable forensic data model for exchange and downstream tooling.',
    icon: <FileCode className="h-4 w-4" />,
    tone: 'text-vig-info bg-vig-info/10 border-vig-info/25',
  },
];

const REPORT_TYPES: Array<{ value: ReportType; label: string; description: string }> = [
  { value: 'full', label: 'Full forensic report', description: 'All sections, findings, and appendices.' },
  { value: 'executive', label: 'Executive summary', description: 'Summary, assessment, and recommended actions.' },
  { value: 'technical', label: 'Technical findings', description: 'Scope, evidence, timeline, findings, and limitations.' },
  { value: 'integrity', label: 'Evidence integrity', description: 'Evidence inventory, hashes, and integrity results.' },
  { value: 'timeline', label: 'Timeline export', description: 'Chronological event timeline only.' },
];

const CONCLUSION_OPTIONS = [
  { value: '', label: 'Not set (pending review)' },
  { value: 'INCONCLUSIVE', label: 'Inconclusive' },
  { value: 'SUSPICIOUS_ACTIVITY_OBSERVED', label: 'Suspicious activity observed' },
  { value: 'EVIDENCE_SUPPORTS_CONFIRMED_INCIDENT', label: 'Evidence supports confirmed incident' },
];

export const Reports: React.FC = () => {
  const { investigations, activeInvestigationId, selectActiveInvestigation, activeInvestigation: selectedInvestigationFromHook } = useInvestigations();
  const selectedInvId = activeInvestigationId;
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedFormat, setSelectedFormat] = useState<ReportFormat>('PDF');
  const [selectedReportType, setSelectedReportType] = useState<ReportType>('full');
  const [generating, setGenerating] = useState(false);
  const [previewing, setPreviewing] = useState(false);
  const [preview, setPreview] = useState<ReportPreviewResponse | null>(null);
  const [investigatorNotes, setInvestigatorNotes] = useState('');
  const [conclusionStatus, setConclusionStatus] = useState('');

  const loadReports = useCallback(async () => {
    if (!selectedInvId) {
      setReports([]);
      setLoading(false);
      return;
    }
    try {
      setLoading(true);
      const res = await investigationsApi.getReports(selectedInvId);
      setReports(Array.isArray(res.data) ? res.data : []);
    } catch {
      toast.error('Failed to load reports for investigation');
      setReports([]);
    } finally {
      setLoading(false);
    }
  }, [selectedInvId]);

  useEffect(() => {
    loadReports();
    setPreview(null);
  }, [loadReports]);

  const handlePreview = async () => {
    if (!selectedInvId) return;
    try {
      setPreviewing(true);
      const res = await investigationsApi.getReportPreview(selectedInvId, selectedReportType);
      setPreview(res.data);
      if (res.data.warnings && res.data.warnings.length > 0) {
        toast(`${res.data.warnings.length} warning(s) found before generation`, { icon: '⚠️' });
      } else {
        toast.success('Preview ready — no blocking warnings');
      }
    } catch {
      toast.error('Failed to load report preview');
      setPreview(null);
    } finally {
      setPreviewing(false);
    }
  };

  const handleGenerate = async () => {
    if (!selectedInvId) return;
    try {
      setGenerating(true);
      const payload: Record<string, unknown> = { report_type: selectedReportType };
      if (investigatorNotes.trim()) payload.investigator_notes = investigatorNotes.trim();
      if (conclusionStatus) payload.conclusion_status = conclusionStatus;
      const res = await investigationsApi.generateReport(selectedInvId, selectedFormat.toLowerCase(), payload);
      toast.success(`${selectedFormat} forensic report created`);
      if (res.data) {
        setReports((prev) => [res.data, ...prev]);
      }
      loadReports();
    } catch {
      toast.error(`Failed to generate ${selectedFormat} report`);
    } finally {
      setGenerating(false);
    }
  };

  const activeInvestigation = investigations.find((item) => item.id === selectedInvId) ?? selectedInvestigationFromHook;
  const totalBytes = reports.reduce((sum, report) => sum + (report.file_size || 0), 0);
  const pdfCount = reports.filter((report) => report.format?.toUpperCase() === 'PDF').length;
  const latestReport = reports.length
    ? [...reports].sort((a, b) => new Date(b.generated_at).getTime() - new Date(a.generated_at).getTime())[0]
    : null;

  const previewWarnings = preview?.warnings ?? [];
  const previewStats = preview?.stats;
  const previewData = (preview?.data ?? {}) as Record<string, unknown>;
  const ruleFindingCount = Array.isArray(previewData.rule_findings) ? previewData.rule_findings.length : 0;
  const mlFindingCount = Array.isArray(previewData.ml_findings) ? previewData.ml_findings.length : 0;

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Output / Disclosure packages"
        title="Reports"
        description="Preview, annotate, and compile forensic investigation reports. Every package stays bound to the active case and its evidence baselines."
        actions={<CaseSelector investigations={investigations} value={selectedInvId || ''} onChange={selectActiveInvestigation} label="Case" className="w-full sm:w-72" />}
        meta={
          <>
            <Badge variant="INFO" size="sm" label={`${reports.length} package(s)`} />
            <span className="font-mono text-[10px] text-vig-text-muted">{formatBytes(totalBytes)} archived</span>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <Stat label="Reports" value={reports.length} icon={<FileCheck2 className="h-4 w-4" />} tone="accent" detail="Generated for this case" />
        <Stat label="PDF reports" value={pdfCount} icon={<FileText className="h-4 w-4" />} tone="danger" detail="Forensic deliverables" />
        <Stat label="Archive size" value={formatBytes(totalBytes)} icon={<HardDrive className="h-4 w-4" />} tone="info" detail="All output formats" />
        <Stat label="Latest export" value={latestReport ? latestReport.format : '—'} icon={<Sparkles className="h-4 w-4" />} detail={latestReport ? formatDate(latestReport.generated_at, 'MMM d, HH:mm') : 'No exports yet'} />
      </div>

      <Card hover={false}>
        <CardHeader
          title="Build a forensic report"
          subtitle="Preview the report, review warnings, add investigator notes, then generate the final package."
          eyebrow="Report compiler"
          action={activeInvestigation ? <Badge variant={activeInvestigation.status} size="sm" label={activeInvestigation.status} dot /> : undefined}
        />
        <div className="space-y-4 p-4">
          <div className="grid gap-3 md:grid-cols-2">
            <Select
              label="Report type"
              value={selectedReportType}
              onChange={(e) => setSelectedReportType(e.target.value as ReportType)}
              options={REPORT_TYPES.map((t) => ({ value: t.value, label: t.label }))}
              helperText={REPORT_TYPES.find((t) => t.value === selectedReportType)?.description}
            />
            <Select
              label="Conclusion status"
              value={conclusionStatus}
              onChange={(e) => setConclusionStatus(e.target.value)}
              options={CONCLUSION_OPTIONS}
              helperText="Only set a conclusion after human review. The system never auto-selects a confirmed incident."
            />
          </div>

          <div className="flex flex-col gap-3 border-t border-vig-border pt-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              {activeInvestigation ? (
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-vig-text-muted">
                  <span className="text-vig-text-secondary">Bound case</span>
                  <span className="max-w-[340px] truncate text-vig-text-primary">{activeInvestigation.name}</span>
                  <span className="h-1 w-1 rounded-full bg-vig-border-strong" />
                  <span>{activeInvestigation.category}</span>
                  <span className="h-1 w-1 rounded-full bg-vig-border-strong" />
                  <span>{activeInvestigation.event_count ?? 0} events</span>
                </div>
              ) : (
                <span className="font-mono text-[10px] text-vig-text-muted">Select a case to bind the package.</span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <Button variant="secondary" loading={previewing} disabled={!selectedInvId} icon={<Eye className="h-3.5 w-3.5" />} onClick={handlePreview}>
                Preview
              </Button>
              <Button loading={generating} disabled={!selectedInvId} icon={<Sparkles className="h-3.5 w-3.5" />} onClick={handleGenerate}>
                Generate {selectedFormat}
              </Button>
            </div>
          </div>

          {preview && (
            <div className="space-y-3 rounded-xl border border-vig-border bg-vig-bg/40 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-semibold text-vig-text-primary">Preview — {preview.report_type} report</div>
                <Badge variant="INFO" size="sm" label={preview.version} />
              </div>
              {previewWarnings.length > 0 ? (
                <Notice tone="warning" title={`${previewWarnings.length} warning(s) before generation`}>
                  <ul className="mt-1 list-disc space-y-1 pl-4 text-[11px] text-vig-text-secondary">
                    {previewWarnings.map((warning, index) => (
                      <li key={index}>{warning}</li>
                    ))}
                  </ul>
                </Notice>
              ) : (
                <Notice tone="success" title="No blocking warnings">
                  Evidence, analysis, and parsing state look complete for this preview.
                </Notice>
              )}
              {previewStats && (
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <div className="rounded-lg border border-vig-border bg-vig-surface-alt/40 p-2.5">
                    <div className="font-mono text-[10px] text-vig-text-muted">Total events</div>
                    <div className="text-sm font-semibold text-vig-text-primary">{previewStats.total_events ?? 0}</div>
                  </div>
                  <div className="rounded-lg border border-vig-border bg-vig-surface-alt/40 p-2.5">
                    <div className="font-mono text-[10px] text-vig-text-muted">Timeline sample</div>
                    <div className="text-sm font-semibold text-vig-text-primary">{previewStats.timeline_sample_count ?? 0}</div>
                  </div>
                  <div className="rounded-lg border border-vig-border bg-vig-surface-alt/40 p-2.5">
                    <div className="font-mono text-[10px] text-vig-text-muted">Rule findings</div>
                    <div className="text-sm font-semibold text-vig-text-primary">{ruleFindingCount}</div>
                  </div>
                  <div className="rounded-lg border border-vig-border bg-vig-surface-alt/40 p-2.5">
                    <div className="font-mono text-[10px] text-vig-text-muted">ML findings</div>
                    <div className="text-sm font-semibold text-vig-text-primary">{mlFindingCount}</div>
                  </div>
                </div>
              )}
            </div>
          )}

          <div className="border-t border-vig-border pt-4">
            <Textarea
              label="Investigator notes"
              placeholder="Optional analyst notes included in the report conclusion section."
              value={investigatorNotes}
              onChange={(e) => setInvestigatorNotes(e.target.value)}
              rows={3}
            />
          </div>

          <div className="grid gap-2.5 md:grid-cols-3">
            {REPORT_FORMATS.map((format) => {
              const selected = selectedFormat === format.value;
              return (
                <button
                  key={format.value}
                  type="button"
                  onClick={() => setSelectedFormat(format.value)}
                  className={`relative rounded-xl border p-3.5 text-left transition-all ${
                    selected
                      ? 'border-vig-accent/55 bg-vig-accent/[0.055] shadow-[0_0_0_1px_rgba(200,250,107,0.12)]'
                      : 'border-vig-border bg-vig-bg/35 hover:border-vig-border-strong hover:bg-vig-surface-alt/50'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className={`grid h-8 w-8 place-items-center rounded-lg border ${format.tone}`}>{format.icon}</span>
                    <span className={`mt-1 grid h-4 w-4 place-items-center rounded-full border ${selected ? 'border-vig-accent bg-vig-accent' : 'border-vig-border-strong'}`}>
                      {selected && <span className="h-1.5 w-1.5 rounded-full bg-[#0b0d08]" />}
                    </span>
                  </div>
                  <div className="mt-3 flex items-center gap-2">
                    <span className="font-mono text-[10px] text-vig-text-secondary">{format.value}</span>
                    <span className="text-xs font-semibold text-vig-text-primary">{format.title}</span>
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-vig-text-muted">{format.description}</p>
                </button>
              );
            })}
          </div>
        </div>
      </Card>

      <Notice tone="info" title="Manifest provenance">
        Generated packages include evidence hashes and custody metadata. Re-verify baselines before disclosing a case outside the workspace.
      </Notice>

      <Card className="p-0" hover={false}>
        <div className="p-4">
          <CardHeader className="border-0 p-0" title="Generated report archive" subtitle="Packages remain available for download for this case." eyebrow={`${reports.length} artifact(s)`} />
        </div>

        {loading ? (
          <div className="py-8"><LoadingSpinner label="Auditing generated reports…" /></div>
        ) : reports.length === 0 ? (
          <div className="p-4">
            <EmptyState
              icon={<FileText className="h-6 w-6" />}
              title="No reports generated yet"
              description="Preview a report above, then generate the first disclosure package for this case."
            />
          </div>
        ) : (
          <Table className="border-0">
            <TableHeader>
              <TableRow>
                <TableHead>Report artifact</TableHead>
                <TableHead>Type / format</TableHead>
                <TableHead>Size</TableHead>
                <TableHead>Generated</TableHead>
                <TableHead>Integrity</TableHead>
                <TableHead className="text-right">Download</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {reports.map((report, index) => {
                const format = report.format?.toUpperCase();
                const isPdf = format === 'PDF';
                const isCsv = format === 'CSV';
                const warningCount = report.warnings?.length ?? 0;
                return (
                  <TableRow key={report.id || index}>
                    <TableCell>
                      <div className="flex min-w-[200px] items-center gap-2.5">
                        <span className={`grid h-7 w-7 shrink-0 place-items-center rounded-lg border ${isPdf ? 'border-vig-danger/25 bg-vig-danger/10 text-vig-danger' : isCsv ? 'border-vig-success/25 bg-vig-success/10 text-vig-success' : 'border-vig-info/25 bg-vig-info/10 text-vig-info'}`}>
                          {isPdf ? <FileText className="h-3.5 w-3.5" /> : isCsv ? <FileSpreadsheet className="h-3.5 w-3.5" /> : <FileCode className="h-3.5 w-3.5" />}
                        </span>
                        <span className="truncate font-mono text-[10px] text-vig-text-primary">{report.filename}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-col gap-1">
                        <Badge variant="INFO" size="sm" label={report.format} />
                        {report.report_type && <span className="font-mono text-[9px] text-vig-text-muted">{report.report_type}{report.version ? ` · ${report.version}` : ''}</span>}
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-nowrap font-mono text-[10px] text-vig-text-secondary">{report.file_size ? formatBytes(report.file_size) : '—'}</TableCell>
                    <TableCell className="whitespace-nowrap font-mono text-[9px] text-vig-text-muted">{formatDate(report.generated_at, 'yyyy-MM-dd HH:mm')}</TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1.5">
                        {report.document_sha256 ? (
                          <span className="font-mono text-[9px] text-vig-text-muted" title={report.document_sha256}>
                            {report.document_sha256.slice(0, 10)}…
                          </span>
                        ) : (
                          <span className="font-mono text-[9px] text-vig-text-muted">—</span>
                        )}
                        {warningCount > 0 && (
                          <span className="inline-flex items-center gap-1 rounded-md border border-vig-warning/30 bg-vig-warning/10 px-1.5 py-0.5 text-[9px] text-vig-warning" title={`${warningCount} warning(s)`}>
                            <ShieldAlert className="h-3 w-3" /> {warningCount}
                          </span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex justify-end">
                        <a href={report.download_url ? `${getBackendRootUrl()}${report.download_url}` : '#'} download={report.filename} className="grid h-8 w-8 place-items-center rounded-lg border border-vig-border text-vig-text-muted transition-colors hover:border-vig-border-strong hover:text-vig-text-primary" title="Download report"><Download className="h-3.5 w-3.5" /></a>
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </Card>
    </div>
  );
};

export default Reports;
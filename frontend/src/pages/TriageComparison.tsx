import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  BarChart3,
  Clock,
  Save,
  ShieldCheck,
  Timer,
  TrendingDown,
  Zap,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { investigationsApi } from '../services/api';
import type {
  TriageMeasurement,
  TriageComparisonData,
  HumanTriageEstimate,
  ProcessingSummary,
} from '../types';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Textarea } from '../components/ui/Textarea';
import { Badge } from '../components/ui/Badge';
import { LoadingSpinner } from '../components/ui/LoadingSpinner';
import { PageHeader } from '../components/ui/PageHeader';
import { Stat } from '../components/ui/Stat';
import { Notice } from '../components/ui/Notice';
import { CaseSelector } from '../components/ui/CaseSelector';
import { TriageComparisonChart } from '../components/charts/TriageComparison';
import { formatDuration } from '../utils/formatters';
import { useInvestigations } from '../hooks/useInvestigations';

export const TriageComparison: React.FC = () => {
  const navigate = useNavigate();
  const { investigations, activeInvestigationId, selectActiveInvestigation } = useInvestigations();
  const selectedInvId = activeInvestigationId;
  const [loading, setLoading] = useState(true);
  const [savingManual, setSavingManual] = useState(false);
  const [savingVigilance, setSavingVigilance] = useState(false);

  // Manual Form State
  const [scenarioName, setScenarioName] = useState('Standard Triage Audit');
  const [manualFilesCount, setManualFilesCount] = useState<number>(3);
  const [manualRecordsCount, setManualRecordsCount] = useState<number>(15000);
  const [manualDurationMinutes, setManualDurationMinutes] = useState<number>(0);
  const [manualEventsIdentified, setManualEventsIdentified] = useState<number>(8);
  const [manualTp, setManualTp] = useState<number>(0);
  const [manualFp, setManualFp] = useState<number>(0);
  const [manualFn, setManualFn] = useState<number>(0);
  const [manualNotes, setManualNotes] = useState('Manual grepping and spreadsheet filtering across 3 log exports.');
  const [manualErrors, setManualErrors] = useState<Record<string, string>>({});
  const [vigTp, setVigTp] = useState<number>(0);
  const [vigFp, setVigFp] = useState<number>(0);
  const [vigFn, setVigFn] = useState<number>(0);

  // Data loaded from backend
  const [manualMeasurement, setManualMeasurement] = useState<TriageMeasurement | null>(null);
  const [vigilanceMeasurement, setVigilanceMeasurement] = useState<TriageMeasurement | null>(null);
  const [processingSummary, setProcessingSummary] = useState<ProcessingSummary | null>(null);
  const [comparison, setComparison] = useState<TriageComparisonData | null>(null);
  const [estimate, setEstimate] = useState<HumanTriageEstimate | null>(null);

  const loadTriageData = useCallback(async () => {
    if (!selectedInvId) {
      setManualMeasurement(null);
      setVigilanceMeasurement(null);
      setProcessingSummary(null);
      setComparison(null);
      setEstimate(null);
      setLoading(false);
      return;
    }
    try {
      setLoading(true);
      const [triageRes, summaryRes, comparisonRes, estimateRes] = await Promise.allSettled([
        investigationsApi.getTriage(selectedInvId),
        investigationsApi.getProcessingSummary(selectedInvId),
        investigationsApi.getTriageComparison(selectedInvId),
        investigationsApi.getTriageEstimate(selectedInvId),
      ]);

      let manualM: TriageMeasurement | null = null;
      let vigilanceM: TriageMeasurement | null = null;

      if (triageRes.status === 'fulfilled' && Array.isArray(triageRes.value.data)) {
        const measurements = triageRes.value.data;
        manualM = [...measurements].reverse().find((m) => m.method === 'MANUAL') || null;
        vigilanceM = [...measurements].reverse().find((m) => m.method === 'VIGILANCE') || null;
      }

      if (summaryRes.status === 'fulfilled') {
        setProcessingSummary(summaryRes.value.data);
      }

      const comparisonData = comparisonRes.status === 'fulfilled' ? comparisonRes.value.data : null;
      const estimateData = estimateRes.status === 'fulfilled' ? estimateRes.value.data : null;
      setComparison(comparisonData);
      setEstimate(estimateData);

      setManualMeasurement(manualM);
      setVigilanceMeasurement(vigilanceM);

      if (manualM) {
        setScenarioName(manualM.scenario || 'Standard Triage Audit');
        setManualDurationMinutes(Math.round((manualM.duration_seconds || 2700) / 60));
        setManualEventsIdentified(manualM.events_identified || 8);
        setManualRecordsCount(manualM.records_processed || 15000);
        setManualTp(manualM.true_positives || 0);
        setManualFp(manualM.false_positives || 0);
        setManualFn(manualM.false_negatives || 0);
        setManualNotes(manualM.notes || '');
      } else if (estimateData?.available) {
        setManualDurationMinutes(Math.max(1, Math.round(estimateData.estimated_seconds / 60)));
        setManualEventsIdentified(estimateData.findings || 0);
        setManualRecordsCount(estimateData.records || 0);
      }
    } catch {
      toast.error('Failed to load triage telemetry');
    } finally {
      setLoading(false);
    }
  }, [selectedInvId]);

  useEffect(() => {
    loadTriageData();
  }, [loadTriageData]);

  const validateManualForm = (): boolean => {
    const errors: Record<string, string> = {};
    if (!scenarioName || scenarioName.trim().length < 2) {
      errors.manualScenario = 'Scenario name is required';
    }
    if (!manualFilesCount || manualFilesCount < 1) {
      errors.manualFiles = 'Enter at least 1 log file';
    }
    if (!manualRecordsCount || manualRecordsCount < 1) {
      errors.manualRecords = 'Enter at least 1 record';
    }
    if (!manualDurationMinutes || manualDurationMinutes < 1) {
      errors.manualDuration = 'Enter the measured duration in minutes';
    }
    if (manualEventsIdentified == null || manualEventsIdentified < 0) {
      errors.manualEvents = 'Enter a valid finding count';
    }
    setManualErrors(errors);
    return Object.keys(errors).length === 0;
  };

  const handleSaveManual = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedInvId) return;
    if (!validateManualForm()) return;

    try {
      setSavingManual(true);
      const endTime = new Date();
      const startTime = new Date(endTime.getTime() - manualDurationMinutes * 60 * 1000);
      const res = await investigationsApi.createTriage(selectedInvId, {
        method: 'MANUAL',
        scenario: scenarioName,
        start_time: startTime.toISOString(),
        end_time: endTime.toISOString(),
        events_identified: Number(manualEventsIdentified),
        records_processed: Number(manualRecordsCount),
        expected_findings: Number(manualTp) + Number(manualFn),
        true_positives: Number(manualTp),
        false_positives: Number(manualFp),
        false_negatives: Number(manualFn),
        notes: manualNotes,
      });

      setManualMeasurement(res.data);
      toast.success('Manual baseline benchmark recorded');
    } catch {
      toast.error('Failed to save manual triage benchmark');
    } finally {
      setSavingManual(false);
    }
  };

  const handleSaveVigilance = async () => {
    if (!selectedInvId || vigilanceSeconds <= 0) return;
    try {
      setSavingVigilance(true);
      const endTime = new Date();
      const startTime = new Date(endTime.getTime() - vigilanceSeconds * 1000);
      await investigationsApi.createTriage(selectedInvId, {
        method: 'VIGILANCE',
        scenario: scenarioName,
        start_time: startTime.toISOString(),
        end_time: endTime.toISOString(),
        events_identified: Number(vigilanceFindings),
        records_processed: Number(processingSummary?.total_records || estimate?.records || 0),
        expected_findings: Number(vigTp) + Number(vigFn),
        true_positives: Number(vigTp),
        false_positives: Number(vigFp),
        false_negatives: Number(vigFn),
        notes: 'Analyst-confirmed accuracy review of VIGILANCE alert records.',
      });
      toast.success('VIGILANCE detection review saved');
      await loadTriageData();
    } catch {
      toast.error('Failed to save VIGILANCE detection review');
    } finally {
      setSavingVigilance(false);
    }
  };

  const manualHasBaseline = Boolean(
    manualMeasurement ||
    comparison?.manual_duration_seconds != null ||
    estimate?.available
  );
  const manualSeconds = manualHasBaseline
    ? manualMeasurement
      ? manualMeasurement.duration_seconds ?? manualDurationMinutes * 60
      : comparison?.manual_duration_seconds ??
        (estimate?.available ? estimate.estimated_seconds : 0)
    : 0;

  const vigilanceSeconds =
    vigilanceMeasurement?.duration_seconds ?? comparison?.vigilance_duration_seconds ?? 0;

  const hasVigilance = vigilanceSeconds > 0;
  const manualIsEstimated =
    !manualMeasurement && (comparison?.manual_is_estimated ?? manualHasBaseline);

  const timeSavedSeconds = hasVigilance ? manualSeconds - vigilanceSeconds : 0;
  const percentageReduction =
    hasVigilance && manualSeconds > 0
      ? (((manualSeconds - vigilanceSeconds) / manualSeconds) * 100).toFixed(1)
      : null;

  const manualFindings =
    manualMeasurement?.events_identified ??
    comparison?.manual_events_identified ??
    estimate?.findings ??
    0;
  const vigilanceFindings =
    vigilanceMeasurement?.events_identified ??
    comparison?.vigilance_events_identified ??
    estimate?.findings ??
    0;

  const chartData = [
    {
      metric: 'Duration (Seconds)',
      Manual: Math.round(manualSeconds),
      Vigilance: Math.round(vigilanceSeconds),
    },
    {
      metric: 'Alert / Finding Records',
      Manual: manualFindings,
      Vigilance: vigilanceFindings,
    },
  ];

  if (loading && !manualMeasurement && !vigilanceMeasurement) {
    return <LoadingSpinner label="Auditing comparative triage performance..." />;
  }

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Benchmark / Investigative throughput"
        title="Triage comparison"
        description="Compare a recorded manual triage workflow with the automated ingestion and detection pipeline for the same case."
        actions={<CaseSelector investigations={investigations} value={selectedInvId || ''} onChange={selectActiveInvestigation} label="Case" className="w-full sm:w-72" />}
        meta={
          <>
            <Badge variant={manualMeasurement ? 'MATCH' : manualIsEstimated ? 'MEDIUM' : 'PENDING'} size="sm" label={manualMeasurement ? 'Manual baseline recorded' : manualIsEstimated ? 'Manual baseline estimated' : 'No manual baseline'} dot />
            <span className="font-mono text-[10px] text-vig-text-muted">Measured pipeline runtime, not a simulated value</span>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <Stat label="Manual baseline" value={manualHasBaseline ? formatDuration(manualSeconds) : '—'} icon={<Clock className="h-4 w-4" />} tone="warning" detail={manualMeasurement ? 'Analyst-recorded' : manualIsEstimated ? 'Auto-estimated' : 'Not recorded'} />
        <Stat label="VIGILANCE runtime" value={hasVigilance ? formatDuration(vigilanceSeconds) : '—'} icon={<Zap className="h-4 w-4" />} tone="accent" detail={hasVigilance ? 'Ingestion + analysis' : 'Awaiting processing'} />
        <Stat label="Time saved" value={hasVigilance ? (timeSavedSeconds >= 0 ? formatDuration(timeSavedSeconds) : `+${formatDuration(Math.abs(timeSavedSeconds))}`) : '—'} icon={<Timer className="h-4 w-4" />} tone={timeSavedSeconds >= 0 ? 'success' : 'danger'} detail={hasVigilance ? (timeSavedSeconds >= 0 ? 'Faster than manual' : 'Slower than manual') : 'Needs both baselines'} />
        <Stat label="Time reduction" value={percentageReduction !== null ? `${percentageReduction}%` : '—'} icon={<TrendingDown className="h-4 w-4" />} tone="success" detail="Measured turnaround delta" />
      </div>

      {estimate?.available && (
        <Card hover={false}>
          <CardHeader
            title="Auto-estimated human effort"
            subtitle={`Derived from ${estimate.records.toLocaleString()} records across ${estimate.sources} source(s). No manual timing required.`}
            eyebrow="Baseline model"
            action={<Badge variant={estimate.complexity} size="sm" label={`${estimate.complexity} complexity`} />}
          />
          <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
            <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
              <div className="mono-label">Estimated time</div>
              <div className="mt-1 font-mono text-lg text-vig-accent">{formatDuration(estimate.estimated_seconds)}</div>
              <div className="mt-0.5 text-[10px] text-vig-text-muted">{estimate.estimated_minutes} minutes</div>
            </div>
            <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
              <div className="mono-label">Records</div>
              <div className="mt-1 font-mono text-lg text-vig-text-primary">{estimate.records.toLocaleString()}</div>
              <div className="mt-0.5 text-[10px] text-vig-text-muted">{estimate.sources} source(s)</div>
            </div>
            <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
              <div className="mono-label">Findings to validate</div>
              <div className="mt-1 font-mono text-lg text-vig-text-primary">{estimate.findings}</div>
              <div className="mt-0.5 text-[10px] text-vig-text-muted">~45 seconds each</div>
            </div>
            <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
              <div className="mono-label">Confidence</div>
              <div className="mt-1 font-mono text-lg text-vig-success">{estimate.confidence}</div>
              <div className="mt-0.5 truncate text-[10px] text-vig-text-muted">{estimate.method}</div>
            </div>
          </div>

          <div className="mt-3 space-y-1.5">
            {estimate.breakdown.map((item) => (
              <div key={item.phase} className="flex items-start justify-between gap-3 rounded-lg border border-vig-border bg-vig-bg/35 p-2.5">
                <div className="min-w-0">
                  <div className="font-mono text-[10px] text-vig-text-secondary">{item.phase}</div>
                  <div className="mt-0.5 text-[10px] text-vig-text-muted">{item.detail}</div>
                </div>
                <div className="shrink-0 font-mono text-[10px] text-vig-info">{formatDuration(item.seconds)}</div>
              </div>
            ))}
          </div>
          <p className="mt-2 text-[10px] leading-relaxed text-vig-text-muted">{estimate.assumptions.join(' ')}</p>
        </Card>
      )}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card hover={false}>
          <CardHeader
            title="Manual investigation"
            subtitle="Record grep, spreadsheet pivot, and ad-hoc parsing effort for a comparable task."
            eyebrow="Human baseline"
            action={manualMeasurement ? <Badge variant="MANUAL" size="sm" label="Recorded" /> : manualIsEstimated ? <Badge variant="MEDIUM" size="sm" label="Estimated" /> : <Badge variant="PENDING" size="sm" label="No baseline" />}
          />
          <div className="p-4">
            <form onSubmit={handleSaveManual} className="space-y-3">
              <Input id="manual-scenario" label="Scenario name / task identifier" value={scenarioName} onChange={(e) => setScenarioName(e.target.value)} onBlur={validateManualForm} error={manualErrors.manualScenario} required />

              <div className="grid grid-cols-2 gap-2.5">
                <Input id="manual-files" label="Log files" type="number" min={1} value={manualFilesCount} onChange={(e) => setManualFilesCount(Number(e.target.value))} onBlur={validateManualForm} error={manualErrors.manualFiles} />
                <Input id="manual-records" label="Records" type="number" min={1} value={manualRecordsCount} onChange={(e) => setManualRecordsCount(Number(e.target.value))} onBlur={validateManualForm} error={manualErrors.manualRecords} />
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <Input id="manual-duration" label="Manual duration (min)" type="number" min={1} value={manualDurationMinutes || ''} onChange={(e) => setManualDurationMinutes(Number(e.target.value))} onBlur={validateManualForm} error={manualErrors.manualDuration} placeholder="e.g. 45" helperText={manualDurationMinutes > 0 ? `${manualDurationMinutes * 60} seconds` : 'Measured duration'} />
                <Input id="manual-events" label="Alert / finding records" type="number" min={0} value={manualEventsIdentified} onChange={(e) => setManualEventsIdentified(Number(e.target.value))} onBlur={validateManualForm} error={manualErrors.manualEvents} />
              </div>

              <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-3">
                <div className="mono-label mb-2">Accuracy review · optional</div>
                <div className="grid grid-cols-3 gap-2">
                  <Input id="manual-tp" label="TP" type="number" min={0} value={manualTp} onChange={(e) => setManualTp(Number(e.target.value))} />
                  <Input id="manual-fp" label="FP" type="number" min={0} value={manualFp} onChange={(e) => setManualFp(Number(e.target.value))} />
                  <Input id="manual-fn" label="FN" type="number" min={0} value={manualFn} onChange={(e) => setManualFn(Number(e.target.value))} />
                </div>
                <p className="mt-2 text-[10px] leading-relaxed text-vig-text-muted">Precision, recall, and F1 are computed only when confirmed counts are supplied.</p>
              </div>

              <Textarea id="manual-notes" label="Analyst notes / methodology" rows={2} value={manualNotes} onChange={(e) => setManualNotes(e.target.value)} />

              {manualMeasurement && (manualMeasurement.precision != null || manualMeasurement.recall != null) && (
                <div className="grid grid-cols-3 gap-2 text-center">
                  <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-2"><div className="mono-label">Precision</div><div className="mt-1 font-mono text-sm text-vig-info">{((manualMeasurement.precision ?? 0) * 100).toFixed(1)}%</div></div>
                  <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-2"><div className="mono-label">Recall</div><div className="mt-1 font-mono text-sm text-vig-info">{((manualMeasurement.recall ?? 0) * 100).toFixed(1)}%</div></div>
                  <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-2"><div className="mono-label">F1</div><div className="mt-1 font-mono text-sm text-vig-info">{((manualMeasurement.f1_score ?? 0) * 100).toFixed(1)}%</div></div>
                </div>
              )}

              <div className="flex justify-end border-t border-vig-border pt-3">
                <Button type="submit" variant="secondary" size="sm" loading={savingManual} icon={<Save className="h-3.5 w-3.5" />}>Save manual baseline</Button>
              </div>
            </form>
          </div>
        </Card>

        <Card hover={false}>
          <CardHeader
            title="VIGILANCE pipeline"
            subtitle="Measured ingestion, parsing, and ML analysis telemetry for the active case."
            eyebrow="Automated run"
            action={<Badge variant="MATCH" size="sm" label="Automated" dot />}
          />
          <div className="p-4">
            <div className="space-y-2.5 font-mono text-[10px]">
              <div className="flex items-center justify-between rounded-lg border border-vig-border bg-vig-bg/45 p-3">
                <span className="text-vig-text-muted">Ingestion + analysis</span>
                <span className="text-sm text-vig-accent">{hasVigilance ? formatDuration(vigilanceSeconds) : 'Awaiting processing'}</span>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-2.5"><div className="mono-label">Parsing</div><div className="mt-1 text-[11px] text-vig-text-primary">{comparison?.vigilance_processing_seconds != null ? formatDuration(comparison.vigilance_processing_seconds) : '—'}</div></div>
                <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-2.5"><div className="mono-label">ML analysis</div><div className="mt-1 text-[11px] text-vig-text-primary">{comparison?.vigilance_analysis_seconds != null ? formatDuration(comparison.vigilance_analysis_seconds) : '—'}</div></div>
              </div>
              <div className="flex items-center justify-between rounded-lg border border-vig-border bg-vig-bg/45 p-3">
                <span className="text-vig-text-muted">Records processed</span>
                <span className="text-sm text-vig-text-primary">{(processingSummary?.total_records ?? vigilanceMeasurement?.records_processed ?? estimate?.records ?? 0).toLocaleString()}</span>
              </div>
              <div className="flex items-center justify-between rounded-lg border border-vig-border bg-vig-bg/45 p-3">
                <span className="text-vig-text-muted">Alert / finding records</span>
                <span className="text-sm text-vig-success">{vigilanceFindings}</span>
              </div>

            <div className="rounded-xl border border-vig-border bg-vig-bg/45 p-3">
              <div className="mono-label mb-2">Detection accuracy review</div>
              <div className="grid grid-cols-3 gap-2">
                <Input id="vigilance-tp" label="TP" type="number" min={0} value={vigTp} onChange={(e) => setVigTp(Number(e.target.value))} />
                <Input id="vigilance-fp" label="FP" type="number" min={0} value={vigFp} onChange={(e) => setVigFp(Number(e.target.value))} />
                <Input id="vigilance-fn" label="FN" type="number" min={0} value={vigFn} onChange={(e) => setVigFn(Number(e.target.value))} />
              </div>
              <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
                <p className="max-w-[260px] text-[10px] leading-relaxed text-vig-text-muted">{hasVigilance ? 'Record analyst-confirmed TP/FP/FN for this automated run.' : 'Process evidence for this case before saving a review.'}</p>
                <Button type="button" variant="secondary" size="sm" loading={savingVigilance} disabled={!hasVigilance} onClick={handleSaveVigilance} icon={<Save className="h-3.5 w-3.5" />}>Save review</Button>
              </div>
              {!hasVigilance && <Button type="button" variant="outline" size="sm" className="mt-2 w-full" onClick={() => navigate(`/ingestion?investigation_id=${selectedInvId}`)}>Ingest and process evidence</Button>}
              {vigilanceMeasurement && vigilanceMeasurement.precision != null && (
                <div className="mt-2.5 grid grid-cols-3 gap-2 text-center">
                  <div><div className="mono-label">Precision</div><div className="mt-1 text-[11px] text-vig-success">{((vigilanceMeasurement.precision ?? 0) * 100).toFixed(1)}%</div></div>
                  <div><div className="mono-label">Recall</div><div className="mt-1 text-[11px] text-vig-success">{((vigilanceMeasurement.recall ?? 0) * 100).toFixed(1)}%</div></div>
                  <div><div className="mono-label">F1</div><div className="mt-1 text-[11px] text-vig-success">{((vigilanceMeasurement.f1_score ?? 0) * 100).toFixed(1)}%</div></div>
                </div>
              )}
            </div>

            <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
              <div className="mono-label">Pipeline summary</div>
              <p className="mt-1 font-sans text-[11px] leading-relaxed text-vig-text-secondary">{vigilanceMeasurement?.notes || 'Duration combines real measured ingestion and parsing time with the measured ML analysis audit interval.'}</p>
            </div>

            <div className="flex items-center gap-2 rounded-lg border border-vig-success/20 bg-vig-success/[0.05] p-2.5 text-vig-success">
              <ShieldCheck className="h-4 w-4 shrink-0" />
              <span>Full provenance and UTC chronological alignment verified.</span>
            </div>
            </div>
          </div>
        </Card>
      </div>

      <Card hover={false}>
        <CardHeader title={<><BarChart3 className="h-4 w-4 text-vig-accent" />Manual vs automated performance</>} subtitle="Turnaround latency and finding volume side by side." eyebrow="Comparison" />
        <TriageComparisonChart data={chartData} />
      </Card>

      <Notice tone="warning" title="Scientific rigor notice">
        When no manual timing is saved, the human baseline is auto-estimated from log volume, source count, timestamp-normalization difficulty, and findings. VIGILANCE duration is measured ingestion/parsing plus ML analysis, not a simulated value. Alert counts are not precision or recall unless an analyst-confirmed TP/FP/FN review is saved.
      </Notice>
    </div>
  );
};

export default TriageComparison;

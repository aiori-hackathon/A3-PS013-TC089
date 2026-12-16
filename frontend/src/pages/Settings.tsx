import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock,
  ExternalLink,
  RefreshCw,
  Save,
  Server,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import toast from 'react-hot-toast';
import { Card, CardHeader } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Input } from '../components/ui/Input';
import { Badge } from '../components/ui/Badge';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Stat } from '../components/ui/Stat';
import { STORAGE_KEYS, DEFAULT_API_BASE } from '../utils/constants';
import { systemApi } from '../services/api';
import type { DiagnosticCheck } from '../services/api';
import { formatDate } from '../utils/formatters';

const REPOSITORY_URL = 'https://github.com/aiori-hackathon/A3-PS013-TC089';

function hostLabel(value: string): string {
  if (value.startsWith('/')) return `${window.location.host}${value}`;
  try {
    return new URL(value).host + new URL(value).pathname.replace(/\/$/, '');
  } catch {
    return value.replace(/^https?:\/\//, '').split('/')[0] || '—';
  }
}

export const Settings: React.FC = () => {
  const [backendUrl, setBackendUrl] = useState(() => {
    return localStorage.getItem(STORAGE_KEYS.BACKEND_URL) || DEFAULT_API_BASE;
  });
  const [testingConnection, setTestingConnection] = useState(false);
  const [connectionStatus, setConnectionStatus] = useState<'success' | 'failed' | null>(null);

  const [diagnostics, setDiagnostics] = useState<DiagnosticCheck[]>([]);
  const [diagnosticsAt, setDiagnosticsAt] = useState<string | null>(null);
  const [runningDiagnostics, setRunningDiagnostics] = useState(false);

  const handleSaveBackendUrl = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = backendUrl.trim().replace(/\/+$/, '');
    if (!trimmed) {
      toast.error('Enter a backend API URL');
      return;
    }
    localStorage.setItem(STORAGE_KEYS.BACKEND_URL, trimmed);
    setBackendUrl(trimmed);
    toast.success('Backend API configuration saved');
  };

  const handleTestConnection = async () => {
    setTestingConnection(true);
    setConnectionStatus(null);
    try {
      await systemApi.checkHealth(backendUrl);
      setConnectionStatus('success');
      toast.success('Backend responded to the health probe');
    } catch {
      setConnectionStatus('failed');
      toast.error('Unable to reach backend API at the entered endpoint');
    } finally {
      setTestingConnection(false);
    }
  };

  const runDiagnostics = useCallback(async (targetUrl: string) => {
    setRunningDiagnostics(true);
    try {
      const checks = await systemApi.diagnostics(targetUrl);
      setDiagnostics(checks);
      setDiagnosticsAt(new Date().toISOString());
    } catch {
      toast.error('Diagnostics could not be executed');
    } finally {
      setRunningDiagnostics(false);
    }
  }, []);

  useEffect(() => {
    runDiagnostics(backendUrl);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleResetDefaults = () => {
    setBackendUrl(DEFAULT_API_BASE);
    localStorage.setItem(STORAGE_KEYS.BACKEND_URL, DEFAULT_API_BASE);
    toast.success('Reset to default backend URL: ' + DEFAULT_API_BASE);
    runDiagnostics(DEFAULT_API_BASE);
  };

  const passed = diagnostics.filter((item) => item.ok === true).length;
  const failed = diagnostics.filter((item) => item.ok === false).length;
  const partial = diagnostics.filter((item) => item.ok === null).length;

  return (
    <div className="stagger flex-1 space-y-6">
      <PageHeader
        eyebrow="Workspace / Local browser configuration"
        title="Workspace settings"
        description="Point the console at a backend, verify connectivity, and inspect live service diagnostics. No evidence leaves this deployment."
        actions={
          <Button variant="secondary" loading={runningDiagnostics} icon={<Activity className="h-4 w-4" />} onClick={() => runDiagnostics(backendUrl)}>
            Run diagnostics
          </Button>
        }
        meta={
          <>
            <Badge variant="INFO" size="sm" label={hostLabel(localStorage.getItem(STORAGE_KEYS.BACKEND_URL) || DEFAULT_API_BASE)} />
            <span className="font-mono text-[10px] text-vig-text-muted">Stored in this browser</span>
          </>
        }
      />

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <Stat label="Backend host" value={hostLabel(backendUrl)} icon={<Server className="h-4 w-4" />} tone="accent" detail={DEFAULT_API_BASE} />
        <Stat label="Checks passed" value={passed} icon={<CheckCircle2 className="h-4 w-4" />} tone="success" detail={`${diagnostics.length} total check(s)`} />
        <Stat label="Checks failed" value={failed} icon={<XCircle className="h-4 w-4" />} tone={failed > 0 ? 'danger' : 'default'} detail={partial > 0 ? `${partial} unverified` : 'No unverified checks'} />
        <Stat label="Last diagnostic" value={diagnosticsAt ? formatDate(diagnosticsAt, 'HH:mm:ss') : '—'} icon={<Clock className="h-4 w-4" />} detail={diagnosticsAt ? formatDate(diagnosticsAt, 'MMM d, yyyy') : 'Not yet run'} />
      </div>

      <Card hover={false}>
        <CardHeader
          title="Backend connection"
          subtitle="Root URL of the VIGILANCE API server handling parsing, detection, and cryptographic verification."
          eyebrow="Endpoint"
          action={<Badge variant={connectionStatus === 'success' ? 'MATCH' : connectionStatus === 'failed' ? 'MISMATCH' : 'PENDING'} size="sm" label={connectionStatus === 'success' ? 'Reachable' : connectionStatus === 'failed' ? 'Unreachable' : 'Not probed'} dot />}
        />

        <form onSubmit={handleSaveBackendUrl} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 sm:items-end">
            <div className="sm:col-span-2">
              <Input
                id="backend-url"
                label="API base URL"
                value={backendUrl}
                onChange={(e) => {
                  setBackendUrl(e.target.value);
                  setConnectionStatus(null);
                }}
                placeholder="http://localhost:8000/api"
                helperText={`Default: ${DEFAULT_API_BASE} · persisted in localStorage`}
                className="font-mono"
                required
              />
            </div>
            <div className="flex gap-2">
              <Button type="button" variant="secondary" loading={testingConnection} icon={<Server className="h-4 w-4" />} onClick={handleTestConnection} className="flex-1">
                Test
              </Button>
              <Button type="submit" variant="primary" icon={<Save className="h-4 w-4" />} className="flex-1">
                Save
              </Button>
            </div>
          </div>

          {connectionStatus === 'success' && (
            <Notice tone="success" title="Health probe succeeded">The configured host answered from {backendUrl}.</Notice>
          )}

          {connectionStatus === 'failed' && (
            <Notice tone="danger" title="Health probe failed">No response from {backendUrl}. Verify the host, port, and CORS configuration.</Notice>
          )}

          <div className="flex flex-col gap-2 border-t border-vig-border pt-3 sm:flex-row sm:items-center sm:justify-between">
            <button type="button" onClick={handleResetDefaults} className="cursor-pointer font-mono text-[10px] text-vig-text-muted underline decoration-vig-border-strong underline-offset-4 transition-colors hover:text-vig-text-secondary">
              Reset to default endpoint
            </button>
            <span className="font-mono text-[9px] text-vig-text-muted">Active: {localStorage.getItem(STORAGE_KEYS.BACKEND_URL) || DEFAULT_API_BASE}</span>
          </div>
        </form>
      </Card>

      <Card className="p-0" hover={false}>
        <div className="p-4">
          <CardHeader
            className="border-0 p-0"
            title="Service diagnostics"
            subtitle="Live checks against the configured backend and its dependent services."
            eyebrow="Health matrix"
            action={
              <div className="flex items-center gap-2">
                <Badge variant="MATCH" size="sm" label={`${passed} pass`} />
                <Badge variant={failed > 0 ? 'MISMATCH' : 'PENDING'} size="sm" label={`${failed} fail`} />
              </div>
            }
          />
        </div>

        {diagnostics.length === 0 ? (
          <div className="px-4 pb-4">
            <div className="grid h-24 place-items-center rounded-xl border border-dashed border-vig-border bg-vig-bg/35 text-xs text-vig-text-muted">
              {runningDiagnostics ? 'Running diagnostics…' : 'No diagnostics recorded yet'}
            </div>
          </div>
        ) : (
          <div className="divide-y divide-vig-border border-t border-vig-border">
            {diagnostics.map((item) => (
              <div key={item.key} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 px-4 py-2.5">
                <div className="flex min-w-0 items-center gap-2.5">
                  {item.ok === true && <CheckCircle2 className="h-4 w-4 shrink-0 text-vig-success" />}
                  {item.ok === false && <XCircle className="h-4 w-4 shrink-0 text-vig-danger" />}
                  {item.ok === null && <Clock className="h-4 w-4 shrink-0 text-vig-warning" />}
                  <span className="truncate text-xs text-vig-text-primary">{item.label}</span>
                </div>
                <div className="flex min-w-0 flex-1 items-center justify-end gap-2.5">
                  <span className="max-w-[60%] truncate text-right font-mono text-[10px] text-vig-text-secondary" title={item.detail}>{item.detail}</span>
                  <Badge variant={item.ok === true ? 'MATCH' : item.ok === false ? 'MISMATCH' : 'MEDIUM'} size="sm" label={item.ok === true ? 'Pass' : item.ok === false ? 'Fail' : 'Unverified'} />
                </div>
              </div>
            ))}
          </div>
        )}

        <div className="flex items-center justify-between border-t border-vig-border px-4 py-2.5 font-mono text-[10px] text-vig-text-muted">
          <span>{diagnosticsAt ? `Last run ${formatDate(diagnosticsAt, 'yyyy-MM-dd HH:mm:ss')}` : 'Not yet run'}</span>
          <button type="button" onClick={() => runDiagnostics(backendUrl)} disabled={runningDiagnostics} className="inline-flex cursor-pointer items-center gap-1.5 transition-colors hover:text-vig-text-secondary disabled:cursor-not-allowed disabled:opacity-50">
            <RefreshCw className={`h-3 w-3 ${runningDiagnostics ? 'animate-spin' : ''}`} />
            Re-run
          </button>
        </div>
      </Card>

      <Card hover={false}>
        <CardHeader
          title="Platform"
          subtitle="Build, architecture, and source."
          eyebrow="Build information"
          action={<Badge variant="NEUTRAL" size="sm" label="v1.0.0" />}
        />

        <div className="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-2">
          <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
            <span className="mono-label block">Interface</span>
            <span className="mt-1 block text-[11px] leading-relaxed text-vig-text-secondary">React 19 · TypeScript · Vite · Tailwind v4</span>
          </div>
          <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
            <span className="mono-label block">Hashing standard</span>
            <span className="mt-1 block text-[11px] leading-relaxed text-vig-text-secondary">SHA-256 (FIPS 180-4) with chained audit records</span>
          </div>
          <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
            <span className="mono-label block">Detection</span>
            <span className="mt-1 block text-[11px] leading-relaxed text-vig-text-secondary">Per-case isolation forest plus temporal sequence model</span>
          </div>
          <div className="rounded-lg border border-vig-border bg-vig-bg/45 p-3">
            <span className="mono-label block">Edition</span>
            <span className="mt-1 block text-[11px] leading-relaxed text-vig-text-secondary">AIORI forensics hackathon · team A3-PS013-TC089</span>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-3 border-t border-vig-border pt-3">
          <a href={REPOSITORY_URL} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1.5 rounded-lg border border-vig-border bg-vig-surface-alt px-3 py-1.5 font-mono text-[10px] text-vig-text-secondary transition-colors hover:border-vig-border-strong hover:text-vig-text-primary">
            <ExternalLink className="h-3.5 w-3.5" />
            Source repository
          </a>
          <span className="inline-flex items-center gap-1.5 font-mono text-[10px] text-vig-text-muted">
            <ShieldCheck className="h-3.5 w-3.5 text-vig-success" />
            All evidence operations remain local to this deployment
          </span>
        </div>
      </Card>

      <Notice tone="warning" title="Forensic integrity and chain-of-custody notice">
        Cryptographic baselines confirm bit-level parity between the stored artifact and its state at ingestion. Recalculation confirms no subsequent tampering within the platform. Baseline calculation cannot attest to authenticity or integrity of the host or network pipeline prior to initial capture.
      </Notice>
    </div>
  );
};

export default Settings;

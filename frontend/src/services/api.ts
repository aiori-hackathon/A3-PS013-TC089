import axios from 'axios';
import { STORAGE_KEYS, DEFAULT_API_BASE } from '../utils/constants';
import type {
  Investigation,
  EvidenceFile,
  EvidenceUploadSummary,
  ProcessingJobStatus,
  Event,
  EventAnnotation,
  EventTag,
  IntegrityVerification,
  DetectionAlert,
  ProcessingSummary,
  TriageMeasurement,
  TriageComparisonData,
  HumanTriageEstimate,
  DashboardStats,
  DemoScenario,
  ReportItem,
  ReportGeneratePayload,
  ReportPreviewResponse,
  ReportReviewPayload,
  ReportMetadataResponse,
  LiveSource,
  LiveWorkerStatus,
  AIModelStatus,
  AlertParameterRegistry,
  AIInsights,
  SavedTimelineView,
  IntegrityChainResult,
  RTMStatus,
  AuthStatus,
  AuthUser
} from '../types';

export function getApiBaseUrl(): string {
  if (typeof window !== 'undefined') {
    const saved = localStorage.getItem(STORAGE_KEYS.BACKEND_URL);
    if (saved) return saved;
  }
  return DEFAULT_API_BASE;
}

export function getBackendRootUrl(): string {
  const apiBase = getApiBaseUrl();
  return apiBase.replace(/\/api\/?$/, '');
}

export const api = axios.create({ withCredentials: true });

// Interceptor to always use the current base URL
api.interceptors.request.use((config) => {
  config.baseURL = getApiBaseUrl();
  config.withCredentials = true;
  return config;
});

export interface CreateInvestigationPayload {
  name: string;
  description?: string;
  category: string;
}

export interface UpdateInvestigationPayload {
  name?: string;
  description?: string;
  category?: string;
  status?: 'ACTIVE' | 'ARCHIVED' | 'CLOSED';
}

export interface EventQueryParams {
  search?: string;
  ip?: string;
  username?: string;
  category?: string;
  severity?: string;
  source?: string;
  tag?: string;
  start_date?: string;
  end_date?: string;
  sort_asc?: boolean;
  page?: number;
  page_size?: number;
}

export interface CreateTriagePayload {
  method: 'MANUAL' | 'VIGILANCE';
  scenario: string;
  start_time: string;
  end_time: string;
  events_identified: number;
  records_processed: number;
  expected_findings?: number;
  true_positives?: number;
  false_positives?: number;
  false_negatives?: number;
  notes?: string;
}

// Workspace access
export const authApi = {
  status: () => api.get<AuthStatus>('/auth/status'),
  login: (email: string, password: string) =>
    api.post<AuthStatus & { user: AuthUser }>('/auth/login', { email, password }),
  logout: () => api.post<{ authenticated: boolean }>('/auth/logout'),
};

  // Investigations
  export const investigationsApi = {
    list: () => api.get<Investigation[]>('/investigations'),
    get: (id: string) => api.get<Investigation>(`/investigations/${id}`),
    create: (data: CreateInvestigationPayload) => api.post<Investigation>('/investigations', data),
    update: (id: string, data: UpdateInvestigationPayload) => api.put<Investigation>(`/investigations/${id}`, data),
    delete: (id: string) => api.delete<{ success: boolean; message?: string }>(`/investigations/${id}`),
    archive: (id: string) => api.post<Investigation>(`/investigations/${id}/archive`),
    getEvents: (id: string, params?: EventQueryParams) =>
      api.get<{ events: Event[]; total: number; page?: number; page_size?: number; total_pages?: number } | Event[]>(`/investigations/${id}/events`, { params }),
    getTimeline: (id: string, params?: EventQueryParams) =>
      api.get<{ events: Event[]; uncertain_events?: Event[]; total?: number; page?: number; page_size?: number; total_pages?: number } | Event[]>(`/investigations/${id}/timeline`, { params }),
    getAlerts: (id: string) => api.get<DetectionAlert[]>(`/investigations/${id}/alerts`),
    getRuleAlerts: (id: string) => api.get<DetectionAlert[]>(`/investigations/${id}/alerts/rule-based`),
    getMLAlerts: (id: string) => api.get<DetectionAlert[]>(`/investigations/${id}/alerts/ml`),
    analyze: (id: string) => api.post<{ alerts: DetectionAlert[]; count: number; message?: string }>(`/investigations/${id}/analyze`),
    getEvidence: (id: string) => api.get<EvidenceFile[]>(`/investigations/${id}/evidence`),
    getProcessingSummary: (id: string) => api.get<ProcessingSummary>(`/investigations/${id}/processing-summary`),
    getSavedViews: (id: string) => api.get<SavedTimelineView[]>(`/investigations/${id}/saved-views`),
    createSavedView: (id: string, data: { name: string; filters: EventQueryParams }) =>
      api.post<SavedTimelineView>(`/investigations/${id}/saved-views`, data),
    updateSavedView: (viewId: string, data: { name?: string; filters?: EventQueryParams }) =>
      api.put<SavedTimelineView>(`/saved-views/${viewId}`, data),
    deleteSavedView: (viewId: string) =>
      api.delete<{ success: boolean }>(`/saved-views/${viewId}`),
    getTimelineExportUrl: (id: string, format: 'csv' | 'jsonl', params?: EventQueryParams) =>
      buildTimelineExportUrl(id, format, params),
    generateReport: (id: string, format: string, payload?: Partial<ReportGeneratePayload>) =>
      api.post<ReportItem>(`/investigations/${id}/report`, { format, ...payload }),
    getReports: (id: string) => api.get<ReportItem[]>(`/investigations/${id}/reports`),
    getReportPreview: (
      id: string,
      reportType = 'full',
      options?: { includeRawEvents?: boolean; maxEvents?: number; maxAlerts?: number }
    ) => {
      const params: Record<string, string | number | boolean> = { report_type: reportType };
      if (options?.includeRawEvents) params.include_raw_events = true;
      if (options?.maxEvents) params.max_events = options.maxEvents;
      if (options?.maxAlerts) params.max_alerts = options.maxAlerts;
      return api.get<ReportPreviewResponse>(`/investigations/${id}/report/preview`, { params });
    },
    reviewReport: (id: string, reportId: string, payload: ReportReviewPayload) =>
      api.post<ReportMetadataResponse>(`/investigations/${id}/reports/${reportId}/review`, payload),
    getTriage: (id: string) => api.get<TriageMeasurement[]>(`/investigations/${id}/triage`),
    createTriage: (id: string, data: CreateTriagePayload) =>
      api.post<TriageMeasurement>(`/investigations/${id}/triage`, data),
    getTriageComparison: (id: string) =>
      api.get<TriageComparisonData>(`/investigations/${id}/triage/comparison`),
    getTriageEstimate: (id: string) =>
      api.get<HumanTriageEstimate>(`/investigations/${id}/triage/estimate`),
  };

// Timeline collaboration
export const timelineCollaborationApi = {
  listTags: (investigationId: string, eventId?: string) =>
    api.get<EventTag[]>(`/investigations/${investigationId}/event-tags`, {
      params: eventId ? { event_id: eventId } : undefined,
    }),
  addTag: (eventId: string, tag: string) =>
    api.post<EventTag>(`/events/${eventId}/tags`, { tag }),
  removeTag: (eventId: string, tag: string) =>
    api.delete<{ success: boolean; event_id: string; tag: string }>(
      `/events/${eventId}/tags/${encodeURIComponent(tag)}`
    ),
  listAnnotations: (eventId: string) =>
    api.get<EventAnnotation[]>(`/events/${eventId}/annotations`),
  addAnnotation: (eventId: string, note: string) =>
    api.post<EventAnnotation>(`/events/${eventId}/annotations`, { note }),
  updateAnnotation: (annotationId: string, note: string) =>
    api.put<EventAnnotation>(`/event-annotations/${annotationId}`, { note }),
  deleteAnnotation: (annotationId: string) =>
    api.delete<{ success: boolean }>(`/event-annotations/${annotationId}`),
};

function buildTimelineExportUrl(
  investigationId: string,
  format: 'csv' | 'jsonl',
  params?: EventQueryParams
): string {
  const base = getApiBaseUrl().replace(/\/$/, '');
  const query = new URLSearchParams({ format });
  if (params) {
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') {
        query.set(key, String(value));
      }
    });
  }
  return `${base}/investigations/${investigationId}/timeline/export?${query.toString()}`;
}

// Evidence
export const evidenceApi = {
  listAll: () => api.get<EvidenceFile[]>('/evidence'),
  upload: (formData: FormData, onUploadProgress?: (progressEvent: { loaded: number; total?: number }) => void) =>
    api.post<EvidenceUploadSummary[]>('/evidence/upload', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
      onUploadProgress
    }),
  get: (id: string) => api.get<EvidenceFile>(`/evidence/${id}`),
  getProcessingJob: (jobId: string) => api.get<ProcessingJobStatus>(`/processing-jobs/${jobId}`),
  verify: (id: string) => api.post<IntegrityVerification>(`/evidence/${id}/verify`),
  getVerifications: (id: string) => api.get<IntegrityVerification[]>(`/evidence/${id}/verifications`),
  demoTamper: (id: string) => api.post(`/evidence/${id}/demo-tamper`),
  demoRestore: (id: string) => api.post(`/evidence/${id}/demo-restore`),
  download: (id: string) => `${getApiBaseUrl()}/evidence/${id}/download`,
};

// Demo
export const demoApi = {
  status: () => api.get<{ demo_mode: boolean }>('/demo/status'),
  getScenarios: () => api.get<DemoScenario[]>('/demo/scenarios'),
  loadScenario: (scenario_id: string) =>
    api.post<{
      investigation_id: string;
      investigation_name: string;
      scenario_id: string;
      files_ingested: number;
      total_events: number;
      total_alerts: number;
      status: string;
    }>('/demo/load-scenario', { scenario_id }),
};

// Dashboard
export const dashboardApi = {
  getStats: () => api.get<DashboardStats>('/dashboard/stats'),
};

// System Health
export interface DiagnosticCheck {
  key: string;
  label: string;
  ok: boolean | null;
  detail: string;
}

function resolveBase(apiBase?: string): string {
  return (apiBase || getApiBaseUrl()).trim().replace(/\/+$/, '');
}

export const systemApi = {
  checkHealth: async (apiBase?: string) => {
    const base = resolveBase(apiBase);
    const root = base.replace(/\/api\/?$/, '');
    try {
      // First try root /health
      return await axios.get(`${root}/health`, { timeout: 4000 });
    } catch {
      // Fallback try /api/health
      return await axios.get(`${base}/health`, { timeout: 4000 });
    }
  },
  diagnostics: async (apiBase?: string): Promise<DiagnosticCheck[]> => {
    const base = resolveBase(apiBase);
    const root = base.replace(/\/api\/?$/, '');
    const checks: DiagnosticCheck[] = [];

    const probe = async (path: string) => {
      const res = await axios.get(`${base}${path}`, { timeout: 4000, withCredentials: true });
      return res.data;
    };

    try {
      const res = await axios.get(`${root}/health`, { timeout: 4000 });
      checks.push({ key: 'health', label: 'API health', ok: res.status < 500, detail: `HTTP ${res.status}` });
    } catch {
      checks.push({ key: 'health', label: 'API health', ok: false, detail: 'No response from /health' });
    }

    try {
      const data = await probe('/ai/status');
      checks.push({
        key: 'detection',
        label: 'Detection engine',
        ok: Boolean(data?.ready),
        detail: data?.ready
          ? `${data.sequence_model || data.model || 'model ready'}`
          : 'Engine reported not ready',
      });
    } catch {
      checks.push({ key: 'detection', label: 'Detection engine', ok: false, detail: 'Status endpoint failed' });
    }

    try {
      const data = await probe('/integrity/runtime');
      const issues = Array.isArray(data?.mismatches) ? data.mismatches.length : 0;
      checks.push({
        key: 'rtm',
        label: 'Runtime tamper monitor',
        ok: issues === 0,
        detail: `${data?.files_checked ?? 0} file(s) checked · ${issues} issue(s)`,
      });
    } catch {
      checks.push({ key: 'rtm', label: 'Runtime tamper monitor', ok: false, detail: 'Runtime status unavailable' });
    }

    try {
      const data = await probe('/demo/status');
      checks.push({
        key: 'demo',
        label: 'Demo workspace',
        ok: true,
        detail: data?.demo_mode ? 'Enabled (tamper controls visible)' : 'Disabled',
      });
    } catch {
      checks.push({ key: 'demo', label: 'Demo workspace', ok: null, detail: 'Status endpoint failed' });
    }

    return checks;
  }
};

export interface CreateLiveSourcePayload {
  investigation_id: string;
  name: string;
  source_path: string;
  mode: 'TAIL' | 'REPLAY' | 'PUSH';
  format_hint?: string;
  timezone_hint?: string;
  reference_year?: number;
  clock_skew_seconds?: number;
  poll_seconds?: number;
  batch_lines?: number;
  auto_start?: boolean;
}

export interface UpdateLiveSourceMetadataPayload {
  timezone_hint: string;
  reference_year: number;
  clock_skew_seconds: number;
}

export const liveApi = {
  status: () => api.get<LiveWorkerStatus>('/live/status'),
  list: (investigationId: string) =>
    api.get<LiveSource[]>('/live/sources', { params: { investigation_id: investigationId } }),
  create: (data: CreateLiveSourcePayload) => api.post<LiveSource>('/live/sources', data),
  start: (id: string) => api.post<LiveSource>(`/live/sources/${id}/start`),
  pause: (id: string) => api.post<LiveSource>(`/live/sources/${id}/pause`),
  updateMetadata: (id: string, data: UpdateLiveSourceMetadataPayload) =>
    api.put<LiveSource>(`/live/sources/${id}`, data),
  delete: (id: string) => api.delete<void>(`/live/sources/${id}`),
};

export const aiApi = {
  status: () => api.get<AIModelStatus>('/ai/status'),
  alertParameters: () => api.get<AlertParameterRegistry>('/ai/alert-parameters'),
  insights: (investigationId: string) => api.get<AIInsights>(`/ai/insights/${investigationId}`),
};

export const integrityApi = {
  chain: (investigationId: string) =>
    api.get<IntegrityChainResult>(`/integrity/chain/${investigationId}`),
  runtime: () => api.get<RTMStatus>('/integrity/runtime'),
  runtimeCheck: () => api.post<RTMStatus>('/integrity/runtime/check'),
};

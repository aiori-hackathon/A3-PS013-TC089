import axios from 'axios';
import { STORAGE_KEYS, DEFAULT_API_BASE } from '../utils/constants';
import type {
  Investigation,
  EvidenceFile,
  EvidenceUploadSummary,
  ProcessingJobStatus,
  Event,
  IntegrityVerification,
  DetectionAlert,
  ProcessingSummary,
  TriageMeasurement,
  TriageComparisonData,
  HumanTriageEstimate,
  DashboardStats,
  DemoScenario,
  ReportItem,
  LiveSource,
  LiveWorkerStatus,
  AIModelStatus,
  AIInsights,
  AssistantQuery,
  AssistantResponse,
  AssistantStatus,
  IntegrityChainResult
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

export const api = axios.create();

// Interceptor to always use the current base URL
api.interceptors.request.use((config) => {
  config.baseURL = getApiBaseUrl();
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
  notes?: string;
}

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
  analyze: (id: string) => api.post<{ alerts: DetectionAlert[]; count: number; message?: string }>(`/investigations/${id}/analyze`),
  getEvidence: (id: string) => api.get<EvidenceFile[]>(`/investigations/${id}/evidence`),
  getProcessingSummary: (id: string) => api.get<ProcessingSummary>(`/investigations/${id}/processing-summary`),
  generateReport: (id: string, format: string) =>
    api.post<ReportItem>(`/investigations/${id}/report`, { format }),
  getReports: (id: string) => api.get<ReportItem[]>(`/investigations/${id}/reports`),
  getTriage: (id: string) => api.get<TriageMeasurement[]>(`/investigations/${id}/triage`),
  createTriage: (id: string, data: CreateTriagePayload) =>
    api.post<TriageMeasurement>(`/investigations/${id}/triage`, data),
  getTriageComparison: (id: string) =>
    api.get<TriageComparisonData>(`/investigations/${id}/triage/comparison`),
  getTriageEstimate: (id: string) =>
    api.get<HumanTriageEstimate>(`/investigations/${id}/triage/estimate`),
};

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
export const systemApi = {
  checkHealth: async () => {
    const root = getBackendRootUrl();
    try {
      // First try root /health
      return await axios.get(`${root}/health`, { timeout: 4000 });
    } catch {
      // Fallback try /api/health
      return await axios.get(`${getApiBaseUrl()}/health`, { timeout: 4000 });
    }
  }
};

export interface CreateLiveSourcePayload {
  investigation_id: string;
  name: string;
  source_path: string;
  mode: 'TAIL' | 'REPLAY';
  format_hint?: string;
  poll_seconds?: number;
  batch_lines?: number;
  auto_start?: boolean;
}

export const liveApi = {
  status: () => api.get<LiveWorkerStatus>('/live/status'),
  list: (investigationId: string) =>
    api.get<LiveSource[]>('/live/sources', { params: { investigation_id: investigationId } }),
  create: (data: CreateLiveSourcePayload) => api.post<LiveSource>('/live/sources', data),
  start: (id: string) => api.post<LiveSource>(`/live/sources/${id}/start`),
  pause: (id: string) => api.post<LiveSource>(`/live/sources/${id}/pause`),
  delete: (id: string) => api.delete<void>(`/live/sources/${id}`),
};

export const aiApi = {
  status: () => api.get<AIModelStatus>('/ai/status'),
  insights: (investigationId: string) => api.get<AIInsights>(`/ai/insights/${investigationId}`),
};

export const assistantApi = {
  status: () => api.get<AssistantStatus>('/assistant/status'),
  query: (data: AssistantQuery) => api.post<AssistantResponse>('/assistant/query', data),
};

export const integrityApi = {
  chain: (investigationId: string) =>
    api.get<IntegrityChainResult>(`/integrity/chain/${investigationId}`),
};

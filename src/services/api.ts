import type {
  AnalysisHistoryEvent,
  CongestionRecord,
  DatasetInfo,
  HealthResponse,
  InterfaceInfo,
  LiveInterfacesResponse,
  LiveSnapshot,
  ModelMeta,
  MonitoringSession,
  NetraSettings,
  NetworkFlow,
  OverviewData,
  Recommendation,
} from '../types/netra';
import { apiUrl, getApiBaseUrl, isNativeApp } from './config';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  if (isNativeApp() && !getApiBaseUrl()) {
    throw new Error(
      'No HTTPS backend URL is configured for this Android app. Open Settings → Backend Connection to set your hosted FastAPI server URL.',
    );
  }

  const controller = new AbortController();
  const timeoutMs = init?.body instanceof FormData ? 90000 : 25000;
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  let res: Response;
  try {
    res = await fetch(apiUrl(path), {
      ...init,
      signal: init?.signal || controller.signal,
      headers: {
        ...(init?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
        ...(init?.headers || {}),
      },
    });
  } catch (err) {
    window.clearTimeout(timer);
    if (err instanceof Error && err.name === 'AbortError') {
      throw new Error('Request timed out waiting for the NETRA backend. Check your connection and server status.');
    }
    const base = getApiBaseUrl();
    throw new Error(
      base
        ? `Unable to reach NETRA backend (${base}). Check internet connectivity, HTTPS certificate, and CORS configuration.`
        : 'Unable to reach NETRA backend. Verify the server is running and try again.',
    );
  }
  window.clearTimeout(timer);

  const text = await res.text();
  let data: any = null;
  let parsedOk = false;
  if (text) {
    try {
      data = JSON.parse(text);
      parsedOk = true;
    } catch {
      parsedOk = false;
    }
  }
  if (!res.ok) {
    const errMsg =
      (parsedOk && data && typeof data === 'object' && (data.error || data.detail)) ||
      (text && !text.trimStart().startsWith('<') ? text.slice(0, 240) : '') ||
      `Request failed (${res.status})`;
    throw new Error(String(errMsg));
  }
  if (!parsedOk || data === null || typeof data !== 'object') {
    const snippet = text.trimStart().startsWith('<')
      ? 'received HTML instead of JSON (check backend URL or server routing)'
      : 'received empty or non-JSON response';
    throw new Error(`Unexpected response from NETRA backend on ${path}: ${snippet}.`);
  }
  return data as T;
}

export const api = {
  health: () => request<HealthResponse>('/api/health'),
  overview: () => request<OverviewData>('/api/overview'),
  interfaces: () => request<{ interfaces: InterfaceInfo[]; monitoring_mode: string; sessions: MonitoringSession[] }>('/api/interfaces'),
  startMonitor: (body: { interface_name: string; duration_limit_sec: number; mode: string }) =>
    request<{ session_id: string; status: string; interface_name: string; mode: string }>('/api/monitor/start', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  pollMonitor: (sessionId: string) =>
    request<{ session: MonitoringSession; interface_counters: InterfaceInfo; recent_flows: NetworkFlow[] }>(
      `/api/monitor/poll?session_id=${encodeURIComponent(sessionId)}`,
      { method: 'POST' },
    ),
  stopMonitor: (sessionId: string) =>
    request<{ session: MonitoringSession | null }>(
      `/api/monitor/stop?session_id=${encodeURIComponent(sessionId)}`,
      { method: 'POST' },
    ),
  liveInterfaces: () => request<LiveInterfacesResponse>('/api/live/interfaces'),
  liveStatus: () => request<LiveSnapshot>('/api/live/status'),
  startLive: (body: { interface_name: string; mode: 'live_scapy' | 'live_counters'; duration_limit_sec: number }) =>
    request<LiveSnapshot>('/api/live/start', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  stopLive: () => request<LiveSnapshot>('/api/live/stop', { method: 'POST' }),
  clearLive: () => request<LiveSnapshot>('/api/live/clear', { method: 'POST' }),
  classification: () =>
    request<{
      model: ModelMeta | null;
      metrics: Record<string, any>;
      distribution: Array<{ name: string; value: number; avg_bps: number; avg_dur: number }>;
      history: NetworkFlow[];
      label_mapping_rules: Array<{ category: string; mapped_labels: string }>;
      is_synthetic: boolean;
    }>('/api/classification'),
  predictFlow: (payload: Record<string, string | number>) =>
    request<{ predicted_category: string; probabilities: Record<string, number>; confidence: number }>(
      '/api/classification/predict',
      { method: 'POST', body: JSON.stringify(payload) },
    ),
  anomalies: () =>
    request<{
      model: ModelMeta | null;
      metrics: Record<string, any>;
      sensitivity: number;
      top_flows: NetworkFlow[];
      timeline: Array<{ window_index: number; timestamp: string; anomaly_count: number; flow_count: number; utilization_pct: number }>;
      is_synthetic: boolean;
      note: string;
    }>('/api/anomalies'),
  setSensitivity: (threshold: number) =>
    request<{ threshold: number; flagged: number; normal: number; metrics: Record<string, any> }>(
      '/api/anomalies/sensitivity',
      { method: 'POST', body: JSON.stringify({ threshold }) },
    ),
  congestion: () =>
    request<{
      model: ModelMeta | null;
      metrics: Record<string, any>;
      current_utilization_pct: number;
      predicted_peak_utilization_pct: number;
      congestion_level: string;
      thresholds: { moderate: number; high: number; critical: number };
      windows: Array<any>;
      forecast: Array<any>;
      is_synthetic: boolean;
    }>('/api/congestion'),
  risk: () =>
    request<{
      distribution: Array<{ name: string; value: number }>;
      top_flows: NetworkFlow[];
      trends: Array<{ window_index: number; timestamp: string; mean_risk: number; max_risk: number; high_count: number }>;
      history: Array<any>;
      has_real_attack_labels: boolean;
      is_synthetic: boolean;
      methodology_note: string;
    }>('/api/risk'),
  flows: (params: Record<string, string | number>) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== '' && v !== undefined && v !== null) qs.set(k, String(v));
    });
    return request<{ items: NetworkFlow[]; total: number; page: number; page_size: number; is_synthetic: boolean }>(
      `/api/flows?${qs.toString()}`,
    );
  },
  recommendations: () =>
    request<{
      dataset_id: string;
      dataset_name: string;
      is_synthetic: boolean;
      current_utilization_pct: number;
      predicted_peak_utilization_pct: number;
      congestion_level: string;
      link_capacity_mbps: number;
      available_headroom_mbps: number;
      policy_note: string;
      category_summary: Record<string, { count: number; bytes: number; avg_anomaly: number }>;
      recommendations: Recommendation[];
    }>('/api/recommendations'),
  evaluation: () =>
    request<{ models: ModelMeta[]; windows: Array<any>; active_dataset: DatasetInfo | null }>('/api/evaluation'),
  predictions: (limit = 20) =>
    request<{
      predictions: Array<{
        id: string;
        model_type: string;
        target_id: string;
        input: Record<string, any>;
        output: { predicted_category: string; probabilities: Record<string, number>; confidence: number };
        created_at: string;
      }>;
    }>(`/api/predictions?limit=${limit}`),
  datasets: () => request<{ datasets: DatasetInfo[] }>('/api/datasets'),
  previewDataset: (id: string) => request<{ dataset: DatasetInfo; preview: NetworkFlow[] }>(`/api/datasets/${id}/preview`),
  uploadDataset: (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return request<any>('/api/datasets/upload', { method: 'POST', body: fd });
  },
  selectDataset: (id: string) => request<any>(`/api/datasets/${id}/select`, { method: 'POST' }),
  deleteDataset: (id: string) => request<any>(`/api/datasets/${id}`, { method: 'DELETE' }),
  generateSynthetic: (windows = 60) =>
    request<any>('/api/datasets/synthetic', { method: 'POST', body: JSON.stringify({ windows }) }),
  trainModels: (datasetId?: string) =>
    request<any>('/api/models/train', { method: 'POST', body: JSON.stringify({ dataset_id: datasetId || null }) }),
  history: (limit = 25) =>
    request<{ events: AnalysisHistoryEvent[]; congestion_history: CongestionRecord[] }>(`/api/history?limit=${limit}`),
  getSettings: () => request<{ settings: NetraSettings }>('/api/settings'),
  updateSettings: (updates: Partial<NetraSettings>) =>
    request<{ settings: NetraSettings }>('/api/settings', { method: 'PUT', body: JSON.stringify(updates) }),
};

export function triggerDownload(url: string, filename: string) {
  const a = document.createElement('a');
  a.href = apiUrl(url);
  a.download = filename;
  a.target = isNativeApp() ? '_blank' : '_self';
  a.rel = 'noopener noreferrer';
  document.body.appendChild(a);
  a.click();
  a.remove();
}

export async function testBackendConnection(baseUrl: string): Promise<HealthResponse> {
  const target = `${baseUrl.replace(/\/+$/, '')}/api/health`;
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 10000);
  try {
    const res = await fetch(target, { signal: controller.signal });
    window.clearTimeout(timer);
    if (!res.ok) {
      throw new Error(`Backend responded with HTTP ${res.status}.`);
    }
    return (await res.json()) as HealthResponse;
  } catch (err) {
    window.clearTimeout(timer);
    if (err instanceof Error && err.name === 'AbortError') {
      throw new Error('Connection test timed out after 10 seconds.');
    }
    throw new Error(
      err instanceof Error ? err.message : 'Unable to reach backend. Verify HTTPS URL and CORS headers.',
    );
  }
}

export function subscribeLiveStream(
  onSnapshot: (snap: LiveSnapshot) => void,
  onConnectionChange?: (state: 'connected' | 'reconnecting' | 'error') => void,
): () => void {
  if (isNativeApp() && !getApiBaseUrl()) {
    onConnectionChange?.('error');
    return () => {};
  }
  const es = new EventSource(apiUrl('/api/live/stream'));
  es.onopen = () => onConnectionChange?.('connected');
  es.addEventListener('snapshot', (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent<string>).data) as LiveSnapshot;
      onSnapshot(parsed);
      onConnectionChange?.('connected');
    } catch {
      // ignore malformed chunk
    }
  });
  es.onerror = () => {
    onConnectionChange?.(es.readyState === EventSource.CONNECTING ? 'reconnecting' : 'error');
  };
  return () => {
    es.close();
  };
}

export type ModuleId =
  | 'overview'
  | 'monitoring'
  | 'classification'
  | 'anomalies'
  | 'congestion'
  | 'risk'
  | 'flows'
  | 'management'
  | 'evaluation'
  | 'datasets'
  | 'reports'
  | 'settings';

export interface HealthResponse {
  status: string;
  engine: string;
  ml_backend?: string;
  python_version?: string;
  sqlite_version?: string;
  database_path?: string;
  table_counts?: Record<string, number>;
  active_dataset?: {
    id: string;
    name: string;
    is_synthetic: number | boolean;
    cleaned_row_count: number;
  } | null;
  models?: Array<{ model_name: string; status: string; trained_at: string | null }>;
  note?: string;
}

export interface AnalysisHistoryEvent {
  id: string;
  event_type: string;
  dataset_id: string | null;
  summary: string;
  details: Record<string, any>;
  created_at: string;
}

export interface CongestionRecord {
  id: string;
  dataset_id: string | null;
  timestamp: string;
  current_utilization_pct: number;
  predicted_peak_utilization_pct: number;
  congestion_level: string;
  mae: number | null;
  rmse: number | null;
  r2: number | null;
}

export interface TimeWindow {
  window_index: number;
  timestamp: string;
  total_bytes: number;
  bytes_in: number;
  bytes_out: number;
  packet_count: number;
  flow_count: number;
  utilization_pct: number;
  predicted_utilization_pct: number | null;
  interactive_count?: number;
  streaming_count?: number;
  file_transfer_count?: number;
  anomaly_count: number;
  congestion_level: string;
  is_test_split?: number;
}

export interface ForecastPoint {
  step: string;
  timestamp: string;
  predicted_utilization_pct: number;
  expected_volume_mb: number;
  expected_packets?: number;
  congestion_level: string;
}

export interface NetworkFlow {
  id: string;
  dataset_id?: string;
  timestamp: string;
  window_index?: number;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  flow_duration: number;
  fwd_packets: number;
  bwd_packets: number;
  packet_count: number;
  bytes_in: number;
  bytes_out: number;
  total_bytes: number;
  avg_packet_size: number;
  bytes_per_sec: number;
  packets_per_sec: number;
  iat_mean: number;
  true_category?: string | null;
  predicted_category?: string | null;
  category_probs?: Record<string, number>;
  category_probs_json?: string | null;
  probabilities?: Record<string, number>;
  known_label?: string | null;
  is_known_attack?: number | null;
  anomaly_score: number;
  is_anomaly: number;
  risk_score: number;
  risk_level: string;
  attack_probability: number | null;
  detection_status: string;
  is_synthetic?: number;
  reason?: string | null;
  severity_note?: string | null;
}

export interface OverviewData {
  empty: boolean;
  dataset?: {
    id: string;
    name: string;
    source_type: string;
    is_synthetic: boolean;
    row_count: number;
  };
  kpis?: {
    total_flows: number;
    total_packets: number;
    incoming_mb: number;
    outgoing_mb: number;
    benign_flows: number;
    suspicious_flows: number;
    detected_anomalies: number;
    high_risk_flows: number;
    current_utilization_pct: number;
    predicted_peak_utilization_pct: number;
    predicted_congestion_status: string;
  };
  time_series?: TimeWindow[];
  category_distribution?: Array<{ name: string; value: number }>;
  protocol_distribution?: Array<{ name: string; value: number }>;
  risk_distribution?: Array<{ name: string; value: number }>;
  forecast?: ForecastPoint[];
}

export interface InterfaceInfo {
  name: string;
  status?: 'up' | 'down' | 'unknown' | string;
  speed_mbps?: number | null;
  mtu?: number | null;
  ipv4?: string | null;
  ipv6?: string | null;
  mac_address?: string | null;
  rx_bytes: number;
  rx_packets: number;
  rx_errors: number;
  tx_bytes: number;
  tx_packets: number;
  tx_errors: number;
  source: string;
  supports_raw_capture: boolean;
  scapy_available?: boolean;
  capture_note?: string;
}

export interface LiveFlow {
  id: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  transport: string;
  direction: 'incoming' | 'outgoing' | 'unknown' | string;
  packet_count: number;
  fwd_packets: number;
  bwd_packets: number;
  bytes_in: number;
  bytes_out: number;
  total_bytes: number;
  flow_duration: number;
  avg_packet_size: number;
  bytes_per_sec: number;
  packets_per_sec: number;
  iat_mean: number;
  first_seen: string;
  last_seen: string;
  ml_status: 'scored' | 'incomplete_features' | 'model_not_trained' | string;
  missing_features: string[];
  predicted_category: string | null;
  category_probs: Record<string, number>;
  anomaly_score: number | null;
  risk_score: number | null;
  risk_level: string | null;
  ml_note: string;
}

export interface LiveHistoryPoint {
  timestamp: string;
  upload_kbps: number;
  download_kbps: number;
  packet_rate_pps: number;
  total_bytes: number;
  active_flows: number;
  tcp_packets: number;
  udp_packets: number;
  icmp_packets: number;
  other_packets: number;
}

export interface LiveEvent {
  id: string;
  timestamp: string;
  level: 'info' | 'warning' | 'error' | string;
  message: string;
}

export interface LiveStats {
  total_packets: number;
  incoming_packets: number;
  outgoing_packets: number;
  total_bytes: number;
  bytes_in: number;
  bytes_out: number;
  upload_bps: number;
  download_bps: number;
  upload_kbps: number;
  download_kbps: number;
  packet_rate_pps: number;
  active_flows: number;
  tcp_packets: number;
  udp_packets: number;
  icmp_packets: number;
  other_packets: number;
}

export interface LiveSnapshot {
  status: 'stopped' | 'running' | 'error' | string;
  mode: 'live_scapy' | 'live_counters' | string;
  session_id: string | null;
  interface_name: string | null;
  local_ips: string[];
  started_at: string | null;
  stopped_at: string | null;
  duration_limit_sec: number;
  scapy_available: boolean;
  psutil_available: boolean;
  supports_raw_capture: boolean;
  last_error: string | null;
  direction_method: string;
  stats: LiveStats;
  protocol_distribution: Array<{ name: string; value: number }>;
  history: LiveHistoryPoint[];
  flows: LiveFlow[];
  events: LiveEvent[];
  required_ml_features: string[];
  updated_at: string;
}

export interface LiveInterfacesResponse {
  interfaces: InterfaceInfo[];
  scapy_available: boolean;
  psutil_available: boolean;
  supports_raw_capture: boolean;
  active_status: string;
  sessions: MonitoringSession[];
}

export interface MonitoringSession {
  id: string;
  interface_name: string;
  mode: string;
  status: string;
  started_at: string;
  stopped_at: string | null;
  packets_captured: number;
  flows_generated: number;
  bytes_in: number;
  bytes_out: number;
  duration_limit_sec: number;
  notes?: string;
}

export interface ModelMeta {
  model_name: string;
  algorithm: string;
  version: string;
  status: string;
  dataset_id: string | null;
  dataset_name?: string | null;
  is_synthetic?: number;
  train_count: number;
  test_count: number;
  metrics_json: string;
  metrics?: Record<string, any>;
  artifact_path?: string | null;
  artifact_name?: string | null;
  artifact_size_kb?: number;
  trained_at: string | null;
  notes?: string | null;
}

export interface DatasetInfo {
  id: string;
  name: string;
  source_type: string;
  is_synthetic: boolean;
  file_path: string | null;
  row_count: number;
  cleaned_row_count: number;
  missing_values: number;
  duplicate_rows: number;
  feature_count: number;
  columns: string[];
  label_column: string | null;
  has_attack_labels: boolean;
  stats: Record<string, any>;
  is_active: boolean;
  created_at: string;
}

export interface Recommendation {
  id: string;
  flow_id?: string;
  src_ip?: string;
  dst_ip?: string;
  protocol?: string;
  scope: string;
  priority: string;
  category: string;
  action: string;
  scheduling: string;
  bandwidth_suggestion: string;
  risk_level: string;
  risk_score?: number;
  anomaly_score?: number;
  explanation: string;
  mode: string;
}

export interface NetraSettings {
  interface_name: string;
  monitoring_duration_sec: number;
  anomaly_sensitivity: number;
  congestion_moderate_pct: number;
  congestion_high_pct: number;
  congestion_critical_pct: number;
  link_capacity_mbps: number;
  export_format: string;
  include_synthetic_label: boolean;
}

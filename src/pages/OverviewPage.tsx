import { useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { AnalysisHistoryEvent, ModuleId, OverviewData } from '../types/netra';
import {
  EmptyState,
  ErrorBanner,
  KpiMetric,
  LoadingState,
  Panel,
  congestionTextColor,
  formatTimeShort,
} from '../components/UiPrimitives';

const CAT_COLORS = ['#3B82F6', '#06B6D4', '#818CF8'];
const RISK_COLORS: Record<string, string> = {
  'Low Risk': '#10B981',
  'Medium Risk': '#F59E0B',
  'High Risk': '#EF4444',
};
const PROTO_COLORS = ['#3B82F6', '#22D3EE', '#6366F1', '#14B8A6', '#F59E0B', '#94A3B8'];

const tooltipStyle = {
  backgroundColor: '#0A111F',
  border: '1px solid #24344F',
  borderRadius: '8px',
  color: '#E2E8F0',
  fontSize: '12px',
};

export function OverviewPage({
  refreshTick,
  liveStatus = 'stopped',
  onNavigate,
}: {
  refreshTick: number;
  liveStatus?: string;
  onNavigate: (id: ModuleId) => void;
}) {
  const [data, setData] = useState<OverviewData | null>(null);
  const [recentActivity, setRecentActivity] = useState<AnalysisHistoryEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, hist] = await Promise.all([
        api.overview(),
        api.history(6).catch(() => ({ events: [], congestion_history: [] })),
      ]);
      setData(res);
      setRecentActivity(hist.events || []);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load overview metrics.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  if (loading && !data) return <LoadingState message="Loading processed network statistics..." />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!data || data.empty || !data.kpis) {
    return (
      <EmptyState
        title="No active network dataset"
        description="Upload a CSV or PCAP file, or generate the labeled synthetic demonstration dataset to begin."
        actionLabel="Open Dataset Management"
        onAction={() => onNavigate('datasets')}
      />
    );
  }

  const k = data.kpis;
  const series = (data.time_series || []).map((w) => ({
    ...w,
    label: formatTimeShort(w.timestamp),
    in_mb: Number((w.bytes_in / (1024 * 1024)).toFixed(2)),
    out_mb: Number((w.bytes_out / (1024 * 1024)).toFixed(2)),
    total_mb: Number((w.total_bytes / (1024 * 1024)).toFixed(2)),
  }));

  const congTone =
    k.predicted_congestion_status === 'Critical'
      ? 'rose'
      : k.predicted_congestion_status === 'High'
      ? 'amber'
      : k.predicted_congestion_status === 'Moderate'
      ? 'cyan'
      : 'emerald';

  const highRiskRatio = k.total_flows > 0 ? k.high_risk_flows / k.total_flows : 0;
  const networkHealth =
    k.predicted_congestion_status === 'Critical' || highRiskRatio > 0.2
      ? { label: 'Critical Attention', color: 'text-rose-400' }
      : k.predicted_congestion_status === 'High' || highRiskRatio > 0.1
      ? { label: 'Degraded', color: 'text-amber-300' }
      : k.predicted_congestion_status === 'Moderate' || k.detected_anomalies > 0
      ? { label: 'Guarded', color: 'text-cyan-300' }
      : { label: 'Healthy', color: 'text-emerald-400' };
  const isLiveRunning = liveStatus === 'running';

  return (
    <div className="space-y-5">
      {data.dataset?.is_synthetic && (
        <div className="rounded-lg bg-amber-950/25 border border-amber-500/25 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-200">
          <span>
            Displaying <strong>explicitly synthetic demonstration data</strong> ({data.dataset.name}). Upload a real CSV (CIC-IDS2017 / ISCX VPN-nonVPN 2016) or PCAP file in Dataset Management to replace it.
          </span>
          <button
            onClick={() => onNavigate('datasets')}
            className="text-amber-300 underline hover:text-amber-100 whitespace-nowrap cursor-pointer"
          >
            Upload Dataset
          </button>
        </div>
      )}

      <div className="rounded-xl bg-[#0B1526] border border-[#1C2E4B] px-5 py-3.5 flex flex-wrap items-center justify-between gap-x-6 gap-y-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="text-slate-400">Network Health:</span>
          <strong className={`text-sm font-semibold ${networkHealth.color}`}>{networkHealth.label}</strong>
          <span aria-hidden="true" className="text-slate-700">·</span>
          <span className={isLiveRunning ? 'text-cyan-300 font-medium' : 'text-slate-400'}>
            {isLiveRunning ? 'Live capture active' : 'Live monitoring stopped'}
          </span>
          <span aria-hidden="true" className="text-slate-700">·</span>
          <span className="text-slate-400">
            Active flows: <strong className="font-mono text-slate-200">{k.total_flows.toLocaleString()}</strong>
          </span>
          <span aria-hidden="true" className="text-slate-700">·</span>
          <span className="text-slate-400">
            High-risk share: <strong className="font-mono text-slate-200">{(highRiskRatio * 100).toFixed(1)}%</strong>
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <button
            onClick={() => onNavigate('monitoring')}
            className="text-cyan-300 hover:text-cyan-200 font-medium cursor-pointer whitespace-nowrap"
          >
            {isLiveRunning ? 'View live capture →' : 'Open Live Monitor →'}
          </button>
          {k.high_risk_flows > 0 && (
            <button
              onClick={() => onNavigate('risk')}
              className="text-rose-300 hover:text-rose-200 cursor-pointer whitespace-nowrap"
            >
              {k.high_risk_flows} high-risk flows →
            </button>
          )}
          <button
            onClick={() => onNavigate('reports')}
            className="text-slate-300 hover:text-white cursor-pointer whitespace-nowrap"
          >
            Executive report →
          </button>
        </div>
      </div>

      {/* 10 Required KPI Metrics in clean 5x2 grid */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        <KpiMetric label="Total Network Flows" value={k.total_flows.toLocaleString()} subtext={data.dataset?.is_synthetic ? 'Synthetic demo' : 'Processed flows'} />
        <KpiMetric label="Total Packets Monitored" value={k.total_packets.toLocaleString()} subtext="Header metadata only" />
        <KpiMetric label="Incoming Bandwidth" value={`${k.incoming_mb.toFixed(1)} MB`} tone="cyan" subtext="Cumulative inbound" />
        <KpiMetric label="Outgoing Bandwidth" value={`${k.outgoing_mb.toFixed(1)} MB`} subtext="Cumulative outbound" />
        <KpiMetric label="Benign Flows" value={k.benign_flows.toLocaleString()} tone="emerald" subtext="Within baseline range" />
        <KpiMetric label="Suspicious Flows" value={k.suspicious_flows.toLocaleString()} tone={k.suspicious_flows > 0 ? 'amber' : 'default'} subtext="Flagged by Isolation Forest" />
        <KpiMetric label="Detected Anomalies" value={k.detected_anomalies.toLocaleString()} tone={k.detected_anomalies > 0 ? 'amber' : 'default'} subtext="Statistical outliers" />
        <KpiMetric label="High-Risk Flows" value={k.high_risk_flows.toLocaleString()} tone={k.high_risk_flows > 0 ? 'rose' : 'emerald'} subtext="Combined risk engine" />
        <KpiMetric label="Current Utilization" value={`${k.current_utilization_pct.toFixed(1)}%`} tone="cyan" subtext="Latest time window" />
        <KpiMetric
          label="Predicted Congestion"
          value={k.predicted_congestion_status}
          tone={congTone}
          subtext={`Peak forecast: ${k.predicted_peak_utilization_pct.toFixed(1)}%`}
        />
      </div>

      {/* Primary Time-Series Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel
          title="Network Traffic Over Time"
          subtitle="Total volume (MB) and flow throughput across chronological time windows"
          className="lg:col-span-7"
        >
          <div className="h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <AreaChart data={series} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3B82F6" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={24} />
                <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Area type="monotone" dataKey="total_mb" name="Total Volume (MB)" stroke="#3B82F6" strokeWidth={2} fill="url(#gradTotal)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel
          title="Incoming vs Outgoing Traffic"
          subtitle="Directional bandwidth comparison per time window (MB)"
          className="lg:col-span-5"
        >
          <div className="h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <LineChart data={series} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={24} />
                <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend wrapperStyle={{ fontSize: 12, color: '#94A3B8' }} />
                <Line type="monotone" dataKey="in_mb" name="Incoming (MB)" stroke="#22D3EE" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="out_mb" name="Outgoing (MB)" stroke="#60A5FA" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      {/* Distribution Row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <Panel title="Traffic Category Distribution" subtitle="Random Forest predicted classes">
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <PieChart>
                <Pie
                  data={data.category_distribution || []}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={52}
                  outerRadius={78}
                  paddingAngle={2}
                  stroke="none"
                >
                  {(data.category_distribution || []).map((_, idx) => (
                    <Cell key={idx} fill={CAT_COLORS[idx % CAT_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} />
                <Legend wrapperStyle={{ fontSize: 11 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Risk Distribution" subtitle="Heuristic + anomaly assessment">
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <BarChart data={data.risk_distribution || []} margin={{ top: 10, right: 10, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="value" name="Flows" radius={[6, 6, 0, 0]}>
                  {(data.risk_distribution || []).map((entry, idx) => (
                    <Cell key={idx} fill={RISK_COLORS[entry.name] || '#3B82F6'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Protocol Distribution" subtitle="Observed transport & application layers">
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <BarChart data={(data.protocol_distribution || []).slice(0, 6)} layout="vertical" margin={{ top: 4, right: 12, left: 6, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" horizontal={false} />
                <XAxis type="number" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="name" tick={{ fill: '#CBD5E1', fontSize: 11 }} width={48} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="value" name="Flows" radius={[0, 6, 6, 0]}>
                  {(data.protocol_distribution || []).slice(0, 6).map((_, idx) => (
                    <Cell key={idx} fill={PROTO_COLORS[idx % PROTO_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      {/* Anomaly Activity & Utilization Trends */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel
          title="Network Utilization Trends"
          subtitle="Actual vs Random Forest Regressor predicted utilization (%)"
          className="lg:col-span-7"
          action={
            <button
              onClick={() => onNavigate('congestion')}
              className={`text-xs font-medium hover:underline cursor-pointer ${congestionTextColor(k.predicted_congestion_status)}`}
            >
              Forecast Details
            </button>
          }
        >
          <div className="h-[230px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <LineChart data={series} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={24} />
                <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Line type="monotone" dataKey="utilization_pct" name="Actual (%)" stroke="#22D3EE" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="predicted_utilization_pct" name="Predicted (%)" stroke="#F59E0B" strokeWidth={2} strokeDasharray="5 4" dot={false} connectNulls />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel
          title="Anomaly Activity"
          subtitle="Flagged Isolation Forest outliers per time window"
          className="lg:col-span-5"
          action={
            <button
              onClick={() => onNavigate('anomalies')}
              className="text-xs font-medium text-cyan-400 hover:underline cursor-pointer"
            >
              Tune Sensitivity
            </button>
          }
        >
          <div className="h-[230px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <BarChart data={series} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={24} />
                <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="anomaly_count" name="Anomalies" fill="#EF4444" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      {/* Recent Activity Feed */}
      <Panel
        title="Recent Activity"
        subtitle="Latest dataset uploads, model retraining runs, threshold updates, and monitoring events from SQLite"
        action={
          <button
            onClick={() => onNavigate('reports')}
            className="text-xs font-medium text-cyan-400 hover:underline cursor-pointer"
          >
            Full Report
          </button>
        }
      >
        {recentActivity.length === 0 ? (
          <p className="text-xs text-slate-400 py-2">No analysis events recorded yet.</p>
        ) : (
          <div className="divide-y divide-[#142036] text-xs">
            {recentActivity.map((ev) => (
              <div key={ev.id} className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1.5">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 min-w-0">
                  <span className="font-mono text-cyan-300 whitespace-nowrap">{ev.event_type.replace('_', ' ')}</span>
                  <span aria-hidden="true" className="text-slate-600 hidden sm:inline">·</span>
                  <span className="text-slate-200 truncate">{ev.summary}</span>
                </div>
                <span className="font-mono text-slate-500 whitespace-nowrap shrink-0">
                  {ev.created_at.slice(0, 19).replace('T', ' ')} UTC
                </span>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}

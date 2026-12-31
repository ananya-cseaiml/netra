import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { ModelMeta, NetworkFlow } from '../types/netra';
import { FlowDetailModal } from '../components/FlowDetailModal';
import { ErrorBanner, KpiMetric, LoadingState, Panel, formatTimeShort } from '../components/UiPrimitives';

const tooltipStyle = { backgroundColor: '#0A111F', border: '1px solid #24344F', borderRadius: '8px', color: '#E2E8F0', fontSize: '12px' };

export function AnomaliesPage({ refreshTick }: { refreshTick: number }) {
  const [data, setData] = useState<{
    model: ModelMeta | null;
    metrics: Record<string, any>;
    sensitivity: number;
    top_flows: NetworkFlow[];
    timeline: Array<{ window_index: number; timestamp: string; anomaly_count: number; flow_count: number; utilization_pct: number }>;
    is_synthetic: boolean;
    note: string;
  } | null>(null);
  const [threshold, setThreshold] = useState(0.58);
  const [loading, setLoading] = useState(true);
  const [applying, setApplying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<NetworkFlow | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.anomalies();
      setData(res);
      setThreshold(res.sensitivity);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load anomaly detection results.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  const handleApplyThreshold = async () => {
    setApplying(true);
    setError(null);
    try {
      await api.setSensitivity(threshold);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to apply threshold.');
    } finally {
      setApplying(false);
    }
  };

  if (loading && !data) return <LoadingState message="Loading Isolation Forest anomaly analysis..." />;
  if (error && !data) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return null;

  const m = data.metrics || {};
  const timeline = data.timeline.map((t) => ({ ...t, label: formatTimeShort(t.timestamp) }));

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} />}

      <div className="rounded-lg bg-[#0D192E] border border-[#1E3254] px-4 py-2.5 text-xs text-slate-300 leading-relaxed">
        <strong className="text-slate-100">Important Interpretation Note:</strong> {data.note}
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <KpiMetric label="Normal Traffic Flows" value={(m.normal_count_total ?? 0).toLocaleString()} tone="emerald" subtext="Below anomaly threshold" />
        <KpiMetric label="Flagged Anomalies" value={(m.flagged_count_total ?? 0).toLocaleString()} tone="amber" subtext={`Score ≥ ${threshold.toFixed(2)}`} />
        <KpiMetric
          label="False-Positive Rate"
          value={m.false_positive_rate !== null && m.false_positive_rate !== undefined ? `${(m.false_positive_rate * 100).toFixed(2)}%` : 'N/A'}
          tone="cyan"
          subtext={data.is_synthetic ? 'Synthetic test labels' : m.ground_truth_source || 'Requires labeled test data'}
        />
        <KpiMetric
          label="Detection F1-Score"
          value={m.f1_score !== null && m.f1_score !== undefined ? `${(m.f1_score * 100).toFixed(1)}%` : 'N/A'}
          subtext={m.precision !== null && m.precision !== undefined ? `P ${(m.precision * 100).toFixed(0)}% · R ${(m.recall * 100).toFixed(0)}%` : 'Unlabeled dataset'}
        />
      </div>

      {/* Adjustable Sensitivity Control */}
      <Panel
        title="Detection Sensitivity Threshold"
        subtitle="Adjust the Isolation Forest score cutoff (lower = more sensitive, higher FPR; higher = stricter, fewer alerts)"
      >
        <div className="flex flex-col sm:flex-row sm:items-center gap-4">
          <input
            type="range"
            min={0.35}
            max={0.85}
            step={0.01}
            value={threshold}
            onChange={(e) => setThreshold(Number(e.target.value))}
            className="flex-1 accent-cyan-400 cursor-pointer"
          />
          <div className="flex items-center gap-3 shrink-0">
            <span className="font-mono text-sm text-cyan-300 w-14 text-right">{threshold.toFixed(2)}</span>
            <button
              onClick={handleApplyThreshold}
              disabled={applying}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
            >
              {applying ? 'Applying...' : 'Apply Threshold'}
            </button>
          </div>
        </div>
        {m.tp !== null && m.tp !== undefined && (
          <div className="mt-3 pt-3 border-t border-[#1A2740] flex flex-wrap gap-x-6 gap-y-1 text-xs text-slate-400">
            <span>TP: <strong className="font-mono text-emerald-400">{m.tp}</strong></span>
            <span>FP: <strong className="font-mono text-amber-300">{m.fp}</strong></span>
            <span>FN: <strong className="font-mono text-rose-400">{m.fn}</strong></span>
            <span>TN: <strong className="font-mono text-slate-200">{m.tn}</strong></span>
            <span className="text-slate-500">({m.ground_truth_source})</span>
          </div>
        )}
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel title="Anomaly Score Distribution" subtitle="Isolation Forest scores normalized [0.0 – 1.0]" className="lg:col-span-6">
          <div className="h-[240px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <BarChart data={m.score_histogram || []} margin={{ top: 10, right: 10, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="range" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <ReferenceLine
                  x={`${(Math.min(9, Math.floor(threshold * 10)) / 10).toFixed(1)}-${((Math.min(9, Math.floor(threshold * 10)) + 1) / 10).toFixed(1)}`}
                  stroke="#F59E0B"
                  strokeDasharray="4 4"
                />
                <Bar dataKey="count" name="Flows" fill="#3B82F6" radius={[5, 5, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Anomaly Timestamps Over Windows" subtitle="Count of flagged statistical outliers across time" className="lg:col-span-6">
          <div className="h-[240px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <LineChart data={timeline} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={24} />
                <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Line type="monotone" dataKey="anomaly_count" name="Flagged Anomalies" stroke="#F59E0B" strokeWidth={2} dot={{ r: 2.5 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      {/* Highest Anomaly Score Flows */}
      <Panel title="Highest Anomaly Score Flows" subtitle="Click any row to inspect full extracted features and isolation context">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#1E2D45] text-slate-400">
                <th className="py-2.5 pr-3 font-medium">Flow ID</th>
                <th className="py-2.5 pr-3 font-medium">Source → Destination</th>
                <th className="py-2.5 pr-3 font-medium">Proto</th>
                <th className="py-2.5 pr-3 font-medium text-right">Pkt/s</th>
                <th className="py-2.5 pr-3 font-medium text-right">Duration (s)</th>
                <th className="py-2.5 pr-3 font-medium text-right">Anomaly Score</th>
                <th className="py-2.5 pr-3 font-medium">Status</th>
                <th className="py-2.5 font-medium">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#142036]">
              {data.top_flows.slice(0, 20).map((f) => (
                <tr
                  key={f.id}
                  onClick={() => setSelectedFlow(f)}
                  className="hover:bg-[#111D33]/80 cursor-pointer transition-colors"
                >
                  <td className="py-2 pr-3 font-mono text-slate-300">{f.id.split('_').pop()}</td>
                  <td className="py-2 pr-3 font-mono text-slate-200 whitespace-nowrap">{f.src_ip} → {f.dst_ip}</td>
                  <td className="py-2 pr-3 font-mono text-cyan-300">{f.protocol}</td>
                  <td className="py-2 pr-3 font-mono text-right text-slate-200">{f.packets_per_sec.toFixed(1)}</td>
                  <td className="py-2 pr-3 font-mono text-right text-slate-300">{f.flow_duration.toFixed(2)}</td>
                  <td className={`py-2 pr-3 font-mono text-right font-semibold ${f.is_anomaly ? 'text-amber-300' : 'text-slate-300'}`}>
                    {f.anomaly_score.toFixed(3)}
                  </td>
                  <td className="py-2 pr-3 whitespace-nowrap text-slate-300">
                    {f.is_anomaly ? 'Flagged Outlier' : 'Normal'}
                  </td>
                  <td className="py-2 text-slate-400 truncate max-w-[240px]">
                    {f.reason || 'Within baseline distribution'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Detection History by Time Window */}
      <Panel
        title="Detection History (Recent Flagged Windows)"
        subtitle="Chronological windows where Isolation Forest flagged one or more statistical outliers"
      >
        {(() => {
          const flaggedWindows = data.timeline
            .filter((t) => t.anomaly_count > 0)
            .slice(-10)
            .reverse();
          if (flaggedWindows.length === 0) {
            return <p className="text-xs text-slate-400 py-2">No windows exceeded the current sensitivity threshold ({threshold.toFixed(2)}).</p>;
          }
          return (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#1E2D45] text-slate-400">
                    <th className="py-2 pr-3 font-medium">Window</th>
                    <th className="py-2 pr-3 font-medium">Timestamp</th>
                    <th className="py-2 pr-3 font-medium text-right">Flagged Outliers</th>
                    <th className="py-2 pr-3 font-medium text-right">Total Flows</th>
                    <th className="py-2 font-medium text-right">Window Utilization</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#142036]">
                  {flaggedWindows.map((w) => (
                    <tr key={w.window_index}>
                      <td className="py-2 pr-3 font-mono text-slate-300">W-{w.window_index}</td>
                      <td className="py-2 pr-3 font-mono text-slate-400">{formatTimeShort(w.timestamp)}</td>
                      <td className="py-2 pr-3 font-mono text-right text-amber-300 font-semibold">{w.anomaly_count}</td>
                      <td className="py-2 pr-3 font-mono text-right text-slate-300">{w.flow_count}</td>
                      <td className="py-2 font-mono text-right text-cyan-300">{w.utilization_pct.toFixed(1)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          );
        })()}
      </Panel>

      <FlowDetailModal flow={selectedFlow} onClose={() => setSelectedFlow(null)} />
    </div>
  );
}

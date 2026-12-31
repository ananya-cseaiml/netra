import { useEffect, useState } from 'react';
import { Download, ShieldCheck } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, triggerDownload } from '../services/api';
import type { Recommendation } from '../types/netra';
import { ErrorBanner, KpiMetric, LoadingState, Panel, congestionTextColor, riskTextColor } from '../components/UiPrimitives';

const tooltipStyle = { backgroundColor: '#0A111F', border: '1px solid #24344F', borderRadius: '8px', color: '#E2E8F0', fontSize: '12px' };

export function ManagementPage({ refreshTick }: { refreshTick: number }) {
  const [data, setData] = useState<{
    dataset_name: string;
    is_synthetic: boolean;
    current_utilization_pct: number;
    predicted_peak_utilization_pct: number;
    congestion_level: string;
    link_capacity_mbps: number;
    available_headroom_mbps: number;
    policy_note: string;
    recommendations: Recommendation[];
  } | null>(null);
  const [priorityFilter, setPriorityFilter] = useState('All');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.recommendations());
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load management recommendations.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  if (loading && !data) return <LoadingState message="Synthesizing QoS & bandwidth recommendations..." />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return null;

  const filtered = data.recommendations.filter((r) => priorityFilter === 'All' || r.priority === priorityFilter);
  const policies = filtered.filter((r) => r.scope === 'Global Link Policy');
  const flowRecs = filtered.filter((r) => r.scope !== 'Global Link Policy');

  const prioColor = (p: string) =>
    p === 'High Priority' ? 'text-cyan-300' : p === 'Normal Priority' ? 'text-blue-300' : 'text-amber-300';

  return (
    <div className="space-y-5">
      <div className="rounded-xl bg-[#0D192E] border border-[#1E3254] px-4 py-3 flex items-start gap-3 text-xs text-slate-300">
        <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <strong className="text-slate-100">Recommendation-Only Safety Mode:</strong> {data.policy_note}
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <KpiMetric label="Link Capacity" value={`${data.link_capacity_mbps.toFixed(0)} Mbps`} subtext="Configured in Settings" />
        <KpiMetric label="Available Headroom" value={`${data.available_headroom_mbps.toFixed(1)} Mbps`} tone="cyan" subtext={`Current load ${data.current_utilization_pct.toFixed(1)}%`} />
        <KpiMetric label="Forecast Peak" value={`${data.predicted_peak_utilization_pct.toFixed(1)}%`} tone={data.congestion_level === 'Critical' ? 'rose' : data.congestion_level === 'High' ? 'amber' : 'emerald'} subtext={data.congestion_level} />
        <KpiMetric label="Total Recommendations" value={data.recommendations.length} subtext="Policy + top-risk flows" />
      </div>

      {/* Link Capacity & Headroom Bar */}
      <Panel
        title="Link Capacity & Forecast Headroom"
        subtitle={`Current load ${data.current_utilization_pct.toFixed(1)}% · Projected peak ${data.predicted_peak_utilization_pct.toFixed(1)}% of ${data.link_capacity_mbps.toFixed(0)} Mbps link`}
        action={
          <button
            onClick={() => triggerDownload('/api/export/recommendations.json', 'netra_recommendations.json')}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#152038] hover:bg-[#1C2B4A] border border-[#24344F] rounded-lg whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export Advice (JSON)
          </button>
        }
      >
        <div className="space-y-2">
          <div className="h-3 rounded-full bg-[#152038] overflow-hidden relative">
            <div
              className="h-full rounded-full bg-gradient-to-r from-blue-600 to-cyan-400 transition-all"
              style={{ width: `${Math.min(100, Math.max(2, data.current_utilization_pct))}%` }}
            />
          </div>
          <div className="flex justify-between text-[11px] font-mono text-slate-400">
            <span>0 Mbps</span>
            <span>Used: {((data.link_capacity_mbps * data.current_utilization_pct) / 100).toFixed(1)} Mbps</span>
            <span>Free: {data.available_headroom_mbps.toFixed(1)} Mbps ({data.link_capacity_mbps.toFixed(0)} Mbps total)</span>
          </div>
        </div>
      </Panel>

      {/* Before-and-After Projected QoS Comparison */}
      {(() => {
        const isHigh = data.congestion_level === 'High' || data.congestion_level === 'Critical';
        const cap = data.link_capacity_mbps || 100;
        const unmanagedMbps = (cap * Math.min(100, data.predicted_peak_utilization_pct)) / 100;
        const interactiveTarget = isHigh ? 35 : 25;
        const streamingTarget = 40;
        const bulkTarget = isHigh ? 25 : 35;

        // Deterministic advisory comparison: equal best-effort share vs policy-weighted QoS share
        const beforeInteractive = Number((unmanagedMbps * 0.22).toFixed(1));
        const afterInteractive = Number(((cap * interactiveTarget) / 100).toFixed(1));
        const beforeStreaming = Number((unmanagedMbps * 0.36).toFixed(1));
        const afterStreaming = Number(((cap * streamingTarget) / 100).toFixed(1));
        const beforeBulk = Number((unmanagedMbps * 0.42).toFixed(1));
        const afterBulk = Number(((cap * bulkTarget) / 100).toFixed(1));

        const comparisonData = [
          { class: 'Interactive', unmanaged_mbps: beforeInteractive, qos_mbps: afterInteractive },
          { class: 'Streaming', unmanaged_mbps: beforeStreaming, qos_mbps: afterStreaming },
          { class: 'File Transfer', unmanaged_mbps: beforeBulk, qos_mbps: afterBulk },
        ];

        const projectedRows = [
          {
            label: 'Interactive Traffic',
            before: `${beforeInteractive} Mbps (shared FIFO)`,
            after: `${afterInteractive} Mbps (${interactiveTarget}% guaranteed)`,
            effect: isHigh ? 'Reduced queuing delay during peaks' : 'Consistent low-latency headroom',
          },
          {
            label: 'Streaming Traffic',
            before: `${beforeStreaming} Mbps (unbounded)`,
            after: `${afterStreaming} Mbps (${streamingTarget}% capped WFQ)`,
            effect: 'Stabilizes jitter under contention',
          },
          {
            label: 'File Transfer / Bulk',
            before: `${beforeBulk} Mbps (competes directly)`,
            after: `${afterBulk} Mbps (${bulkTarget}% rate-shaped)`,
            effect: isHigh ? 'Defers bulk bursts off peak window' : 'Uses spare link capacity fairly',
          },
        ];

        return (
          <Panel
            title="Before-and-After Projected Comparison (Advisory Estimate)"
            subtitle="Contrast between unmanaged best-effort peak load and recommended QoS bandwidth reservations — no real network settings are changed"
          >
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
              <div className="lg:col-span-6 h-[220px] w-full">
                <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
                  <BarChart data={comparisonData} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                    <XAxis dataKey="class" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} unit="M" />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar dataKey="unmanaged_mbps" name="Before (Unmanaged FIFO)" fill="#64748B" radius={[5, 5, 0, 0]} />
                    <Bar dataKey="qos_mbps" name="After (Recommended QoS)" fill="#22D3EE" radius={[5, 5, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="lg:col-span-6 overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#1E2D45] text-slate-400">
                      <th className="py-2 pr-3 font-medium">Traffic Class</th>
                      <th className="py-2 pr-3 font-medium">Before</th>
                      <th className="py-2 pr-3 font-medium">Recommended After</th>
                      <th className="py-2 font-medium">Expected Outcome</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#142036]">
                    {projectedRows.map((row) => (
                      <tr key={row.label}>
                        <td className="py-2.5 pr-3 font-medium text-slate-100 whitespace-nowrap">{row.label}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-400 whitespace-nowrap">{row.before}</td>
                        <td className="py-2.5 pr-3 font-mono text-cyan-300 whitespace-nowrap">{row.after}</td>
                        <td className="py-2.5 text-slate-300">{row.effect}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </Panel>
        );
      })()}

      {/* Filter Segmented Control */}
      <div className="flex items-center gap-1 p-1 bg-[#0D1526] border border-[#1E2D45] rounded-lg w-fit">
        {['All', 'High Priority', 'Normal Priority', 'Background'].map((tab) => (
          <button
            key={tab}
            onClick={() => setPriorityFilter(tab)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              priorityFilter === tab ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab}
          </button>
        ))}
      </div>

      {policies.length > 0 && (
        <Panel
          title="Link-Level QoS & Scheduling Recommendations"
          subtitle={`Adapted to predicted ${data.congestion_level} congestion (${data.predicted_peak_utilization_pct.toFixed(1)}% peak)`}
        >
          <div className="divide-y divide-[#18253D]">
            {policies.map((r) => (
              <div key={r.id} className="py-4 first:pt-0 last:pb-0 grid grid-cols-1 lg:grid-cols-12 gap-3 items-start">
                <div className="lg:col-span-3">
                  <div className={`text-xs font-semibold ${prioColor(r.priority)}`}>{r.priority}</div>
                  <div className="text-sm font-medium text-slate-100 mt-0.5">{r.category}</div>
                  <div className="text-[11px] text-slate-500 font-mono mt-0.5">{r.id}</div>
                </div>
                <div className="lg:col-span-6 space-y-1">
                  <div className="text-sm text-slate-100 font-medium">{r.action}</div>
                  <p className="text-xs text-slate-400 leading-relaxed">{r.explanation}</p>
                </div>
                <div className="lg:col-span-3 lg:text-right text-xs space-y-1">
                  <div className="text-cyan-300 font-mono">{r.bandwidth_suggestion}</div>
                  <div className="text-slate-400">{r.scheduling}</div>
                  <div className={`text-[11px] ${congestionTextColor(data.congestion_level)}`}>Advisory only</div>
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}

      <Panel title="Per-Flow Prioritization Suggestions" subtitle="Derived from predicted traffic category, risk score, and anomaly score">
        {flowRecs.length === 0 ? (
          <p className="text-xs text-slate-400 py-4 text-center">No flow recommendations match this priority filter.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2.5 pr-3 font-medium">Flow</th>
                  <th className="py-2.5 pr-3 font-medium">Category</th>
                  <th className="py-2.5 pr-3 font-medium">Recommended Priority</th>
                  <th className="py-2.5 pr-3 font-medium">Scheduling</th>
                  <th className="py-2.5 pr-3 font-medium">Risk</th>
                  <th className="py-2.5 font-medium">Explanation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {flowRecs.map((r) => (
                  <tr key={r.id} className="align-top hover:bg-[#111D33]/50">
                    <td className="py-2.5 pr-3 font-mono text-slate-200 whitespace-nowrap">
                      <div>{r.scope}</div>
                      <div className="text-[11px] text-slate-500">{r.src_ip} → {r.dst_ip}</div>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-300 whitespace-nowrap">{r.category.replace(' Traffic', '')}</td>
                    <td className={`py-2.5 pr-3 font-medium whitespace-nowrap ${prioColor(r.priority)}`}>{r.priority}</td>
                    <td className="py-2.5 pr-3 text-slate-300 max-w-[180px]">{r.scheduling}</td>
                    <td className={`py-2.5 pr-3 whitespace-nowrap font-medium ${riskTextColor(r.risk_level)}`}>{r.risk_level}</td>
                    <td className="py-2.5 text-slate-400 leading-relaxed min-w-[240px]">{r.explanation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

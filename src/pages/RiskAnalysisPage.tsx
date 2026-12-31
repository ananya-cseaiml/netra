import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { NetworkFlow } from '../types/netra';
import { FlowDetailModal } from '../components/FlowDetailModal';
import { ErrorBanner, KpiMetric, LoadingState, Panel, formatTimeShort, riskTextColor } from '../components/UiPrimitives';

const RISK_COLORS: Record<string, string> = {
  'Low Risk': '#10B981',
  'Medium Risk': '#F59E0B',
  'High Risk': '#EF4444',
};
const tooltipStyle = { backgroundColor: '#0A111F', border: '1px solid #24344F', borderRadius: '8px', color: '#E2E8F0', fontSize: '12px' };

export function RiskAnalysisPage({ refreshTick }: { refreshTick: number }) {
  const [data, setData] = useState<{
    distribution: Array<{ name: string; value: number }>;
    top_flows: NetworkFlow[];
    trends: Array<{ window_index: number; timestamp: string; mean_risk: number; max_risk: number; high_count: number }>;
    has_real_attack_labels: boolean;
    is_synthetic: boolean;
    methodology_note: string;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<NetworkFlow | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.risk());
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load risk analysis.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  if (loading && !data) return <LoadingState message="Analyzing flow risk profiles..." />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return null;

  const getCount = (lvl: string) => data.distribution.find((d) => d.name === lvl)?.value || 0;
  const trends = data.trends.map((t) => ({ ...t, label: formatTimeShort(t.timestamp) }));
  const totalFlows = Math.max(1, getCount('Low Risk') + getCount('Medium Risk') + getCount('High Risk'));
  const meanRiskScore =
    data.trends.length > 0
      ? data.trends.reduce((acc, t) => acc + t.mean_risk, 0) / data.trends.length
      : 0;
  const peakRiskScore =
    data.trends.length > 0 ? Math.max(...data.trends.map((t) => t.max_risk)) : 0;
  const overallSeverity =
    meanRiskScore >= 55 ? 'High Risk' : meanRiskScore >= 30 ? 'Medium Risk' : 'Low Risk';
  const highRiskShare = (getCount('High Risk') / totalFlows) * 100;

  return (
    <div className="space-y-5">
      <div className="rounded-lg bg-[#0D192E] border border-[#1E3254] px-4 py-2.5 text-xs text-slate-300 leading-relaxed">
        <strong className="text-slate-100">Methodology Distinction:</strong> {data.methodology_note}
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <KpiMetric
          label="Network Risk Score"
          value={`${meanRiskScore.toFixed(1)} / 100`}
          tone={overallSeverity === 'High Risk' ? 'rose' : overallSeverity === 'Medium Risk' ? 'amber' : 'emerald'}
          subtext={`Severity: ${overallSeverity} · Peak ${peakRiskScore.toFixed(1)}`}
        />
        <KpiMetric label="Low Risk Flows" value={getCount('Low Risk').toLocaleString()} tone="emerald" subtext="Baseline behavior" />
        <KpiMetric label="Medium Risk Flows" value={getCount('Medium Risk').toLocaleString()} tone="amber" subtext="Elevated stats or mild outlier" />
        <KpiMetric label="High Risk Flows" value={getCount('High Risk').toLocaleString()} tone="rose" subtext={`${highRiskShare.toFixed(1)}% of all flows`} />
        <KpiMetric
          label="Verified Attack Labels"
          value={data.has_real_attack_labels ? 'Present' : 'Not Provided'}
          tone={data.has_real_attack_labels ? 'cyan' : 'default'}
          subtext={data.is_synthetic ? 'Demo uses synthetic flags only' : 'Attack prob shown when labeled'}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel title="Overall Risk Distribution" subtitle="Flows grouped into Low, Medium, and High Risk" className="lg:col-span-5">
          <div className="h-[240px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <BarChart data={data.distribution} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="value" name="Flows" radius={[6, 6, 0, 0]}>
                  {data.distribution.map((entry, idx) => (
                    <Cell key={idx} fill={RISK_COLORS[entry.name] || '#3B82F6'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Risk Score Trends" subtitle="Mean and peak risk heuristic scores across time windows" className="lg:col-span-7">
          <div className="h-[240px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <LineChart data={trends} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={22} />
                <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Line type="monotone" dataKey="max_risk" name="Peak Risk Score" stroke="#EF4444" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="mean_risk" name="Mean Risk Score" stroke="#22D3EE" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      <Panel
        title="Explainable Risk Indicators"
        subtitle="Key behavioral and statistical factors contributing to flow risk scores (heuristic combined with Isolation Forest output)"
      >
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="rounded-lg bg-[#080E1B] border border-[#1E2D45] p-3.5 space-y-1">
            <div className="font-semibold text-cyan-300">Isolation Forest Deviation</div>
            <p className="text-slate-400 leading-relaxed">
              Contributes the primary weight when a flow isolates unusually quickly relative to normal training flows across duration, packet size, and IAT.
            </p>
          </div>
          <div className="rounded-lg bg-[#080E1B] border border-[#1E2D45] p-3.5 space-y-1">
            <div className="font-semibold text-amber-300">Packet & Throughput Z-Scores</div>
            <p className="text-slate-400 leading-relaxed">
              Flags spikes in packets/sec and bytes/sec measured strictly against baseline statistics fitted on normal training flows (no test leakage).
            </p>
          </div>
          <div className="rounded-lg bg-[#080E1B] border border-[#1E2D45] p-3.5 space-y-1">
            <div className="font-semibold text-rose-300">Verified Attack Separation</div>
            <p className="text-slate-400 leading-relaxed">
              Heuristic risk scores measure statistical suspicion, not confirmed attacks. Verified attack probabilities appear only when real labeled datasets are uploaded.
            </p>
          </div>
        </div>
      </Panel>

      <Panel title="Top 10 Highest-Risk Flows" subtitle="Select any flow to inspect anomaly score, risk heuristic, and raw extracted features">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#1E2D45] text-slate-400">
                <th className="py-2.5 pr-3 font-medium">Flow ID</th>
                <th className="py-2.5 pr-3 font-medium">Source → Destination</th>
                <th className="py-2.5 pr-3 font-medium">Proto</th>
                <th className="py-2.5 pr-3 font-medium">Category</th>
                <th className="py-2.5 pr-3 font-medium text-right">Anomaly Score</th>
                <th className="py-2.5 pr-3 font-medium text-right">Risk Score</th>
                <th className="py-2.5 pr-3 font-medium text-right">Attack Prob</th>
                <th className="py-2.5 font-medium text-right">Risk Level</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#142036]">
              {data.top_flows.map((f) => (
                <tr key={f.id} onClick={() => setSelectedFlow(f)} className="hover:bg-[#111D33]/80 cursor-pointer">
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{f.id.split('_').pop()}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-100 whitespace-nowrap">{f.src_ip} → {f.dst_ip}</td>
                  <td className="py-2.5 pr-3 font-mono text-cyan-300">{f.protocol}</td>
                  <td className="py-2.5 pr-3 text-slate-300 whitespace-nowrap">{f.predicted_category}</td>
                  <td className="py-2.5 pr-3 font-mono text-right text-slate-200">{f.anomaly_score.toFixed(3)}</td>
                  <td className={`py-2.5 pr-3 font-mono text-right font-semibold ${riskTextColor(f.risk_level)}`}>{f.risk_score.toFixed(1)}</td>
                  <td className="py-2.5 pr-3 font-mono text-right text-slate-400">
                    {f.attack_probability !== null && f.attack_probability !== undefined ? `${(f.attack_probability * 100).toFixed(1)}%` : 'N/A'}
                  </td>
                  <td className={`py-2.5 text-right font-medium whitespace-nowrap ${riskTextColor(f.risk_level)}`}>{f.risk_level}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <FlowDetailModal flow={selectedFlow} onClose={() => setSelectedFlow(null)} />
    </div>
  );
}

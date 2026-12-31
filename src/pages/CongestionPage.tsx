import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { ModelMeta } from '../types/netra';
import { ErrorBanner, KpiMetric, LoadingState, Panel, congestionTextColor, formatTimeShort } from '../components/UiPrimitives';

const tooltipStyle = { backgroundColor: '#0A111F', border: '1px solid #24344F', borderRadius: '8px', color: '#E2E8F0', fontSize: '12px' };

export function CongestionPage({ refreshTick }: { refreshTick: number }) {
  const [data, setData] = useState<{
    model: ModelMeta | null;
    metrics: Record<string, any>;
    current_utilization_pct: number;
    predicted_peak_utilization_pct: number;
    congestion_level: string;
    thresholds: { moderate: number; high: number; critical: number };
    windows: Array<any>;
    forecast: Array<any>;
    is_synthetic: boolean;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.congestion());
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load congestion forecast.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  if (loading && !data) return <LoadingState message="Loading congestion regression forecasts..." />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return null;

  const m = data.metrics || {};
  const chartData = [
    ...data.windows.map((w) => ({
      label: formatTimeShort(w.timestamp),
      actual: w.utilization_pct,
      predicted: w.predicted_utilization_pct,
      forecast: null as number | null,
      split: w.is_test_split ? 'Chronological Test' : 'Train',
    })),
    ...data.forecast.map((f) => ({
      label: f.step,
      actual: null as number | null,
      predicted: null as number | null,
      forecast: f.predicted_utilization_pct,
      split: 'Forecast',
    })),
  ];

  const tone =
    data.congestion_level === 'Critical'
      ? 'rose'
      : data.congestion_level === 'High'
      ? 'amber'
      : data.congestion_level === 'Moderate'
      ? 'cyan'
      : 'emerald';

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <KpiMetric label="Current Utilization" value={`${data.current_utilization_pct.toFixed(1)}%`} tone="cyan" subtext="Latest window" />
        <KpiMetric label="Predicted Peak (6m)" value={`${data.predicted_peak_utilization_pct.toFixed(1)}%`} tone={tone} subtext="Recursive RF forecast" />
        <KpiMetric label="Congestion Warning" value={data.congestion_level} tone={tone} subtext={`High ≥ ${data.thresholds.high}%`} />
        <KpiMetric label="Test MAE" value={m.mae !== null && m.mae !== undefined ? `${m.mae.toFixed(2)}%` : '—'} subtext="Mean Absolute Error" />
        <KpiMetric label="Test RMSE" value={m.rmse !== null && m.rmse !== undefined ? `${m.rmse.toFixed(2)}%` : '—'} subtext={m.r2 !== null && m.r2 !== undefined ? `R² = ${m.r2.toFixed(3)}` : 'Root Mean Square Error'} />
      </div>

      <Panel
        title="Actual vs Predicted Utilization & Future Forecast"
        subtitle={m.chronological_split || 'Strict chronological train/test separation to prevent data leakage'}
      >
        <div className="h-[300px] w-full">
          <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
            <LineChart data={chartData} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
              <XAxis dataKey="label" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={22} />
              <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip contentStyle={tooltipStyle} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <ReferenceLine y={data.thresholds.high} stroke="#F59E0B" strokeDasharray="4 4" label={{ value: 'High', fill: '#F59E0B', fontSize: 10, position: 'insideTopRight' }} />
              <ReferenceLine y={data.thresholds.critical} stroke="#EF4444" strokeDasharray="4 4" label={{ value: 'Critical', fill: '#EF4444', fontSize: 10, position: 'insideTopRight' }} />
              <Line type="monotone" dataKey="actual" name="Actual Utilization (%)" stroke="#22D3EE" strokeWidth={2} dot={false} connectNulls />
              <Line type="monotone" dataKey="predicted" name="Model Fit / Test (%)" stroke="#60A5FA" strokeWidth={2} strokeDasharray="4 4" dot={false} connectNulls />
              <Line type="monotone" dataKey="forecast" name="6-Step Forecast (%)" stroke="#F59E0B" strokeWidth={2.5} dot={{ r: 3.5 }} connectNulls />
            </LineChart>
          </ResponsiveContainer>
        </div>
        {m.calibration_note && (
          <p className="mt-3 text-[11px] text-slate-400">{m.calibration_note}</p>
        )}
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel title="Expected Traffic Volume (Forecast)" subtitle="Projected MB per upcoming 1-minute window" className="lg:col-span-5">
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <BarChart data={data.forecast} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="step" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="expected_volume_mb" name="Expected MB" fill="#3B82F6" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Forecast Horizon Breakdown" subtitle="Predicted utilization severity using configured thresholds" className="lg:col-span-7">
          {data.forecast.length === 0 ? (
            <p className="text-sm text-slate-400 py-8 text-center">
              Insufficient historical time windows for forecasting (minimum 12 windows required).
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#1E2D45] text-slate-400">
                    <th className="py-2.5 pr-3 font-medium">Horizon</th>
                    <th className="py-2.5 pr-3 font-medium">Target Timestamp</th>
                    <th className="py-2.5 pr-3 font-medium text-right">Predicted Util</th>
                    <th className="py-2.5 pr-3 font-medium text-right">Expected Vol</th>
                    <th className="py-2.5 pr-3 font-medium text-right">Expected Pkts</th>
                    <th className="py-2.5 font-medium text-right">Severity Level</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#142036]">
                  {data.forecast.map((f) => (
                    <tr key={f.step}>
                      <td className="py-2.5 pr-3 font-mono text-cyan-300">{f.step}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400">{formatTimeShort(f.timestamp)}</td>
                      <td className="py-2.5 pr-3 font-mono text-right text-slate-100 font-semibold">{f.predicted_utilization_pct.toFixed(1)}%</td>
                      <td className="py-2.5 pr-3 font-mono text-right text-slate-300">{f.expected_volume_mb.toFixed(2)} MB</td>
                      <td className="py-2.5 pr-3 font-mono text-right text-slate-300">{f.expected_packets ? f.expected_packets.toLocaleString() : '—'}</td>
                      <td className={`py-2.5 text-right font-medium ${congestionTextColor(f.congestion_level)}`}>{f.congestion_level}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </div>

      {/* Forecast Explanation */}
      {(() => {
        const recent = data.windows.slice(-3);
        const prior = data.windows.slice(-6, -3);
        const avg = (arr: any[]) =>
          arr.length > 0 ? arr.reduce((s, w) => s + Number(w.utilization_pct || 0), 0) / arr.length : 0;
        const recentAvg = avg(recent);
        const priorAvg = avg(prior);
        const delta = recentAvg - priorAvg;
        const trendLabel =
          delta > 3 ? `Rising (+${delta.toFixed(1)}% vs prior 3 windows)` : delta < -3 ? `Easing (${delta.toFixed(1)}% vs prior 3 windows)` : `Stable (${delta >= 0 ? '+' : ''}${delta.toFixed(1)}% vs prior 3 windows)`;
        const peakStep = data.forecast.reduce(
          (best, cur) => (cur.predicted_utilization_pct > (best?.predicted_utilization_pct ?? -1) ? cur : best),
          null as any,
        );
        const gapToHigh = data.thresholds.high - data.predicted_peak_utilization_pct;
        const gapToCrit = data.thresholds.critical - data.predicted_peak_utilization_pct;

        return (
          <Panel
            title="Forecast Explanation"
            subtitle="Plain-language breakdown of how the Random Forest Regressor reached this congestion outlook"
          >
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
              <div className="rounded-lg bg-[#080E1B] border border-[#1E2D45] p-3.5 space-y-1">
                <div className="text-slate-400">Recent Utilization Momentum</div>
                <div className="text-sm font-semibold text-slate-100 font-mono">{trendLabel}</div>
                <p className="text-slate-400 leading-relaxed">
                  Lagged window utilization averaged <span className="font-mono text-slate-200">{recentAvg.toFixed(1)}%</span> over the last 3 intervals compared with <span className="font-mono text-slate-200">{priorAvg.toFixed(1)}%</span> before that.
                </p>
              </div>
              <div className="rounded-lg bg-[#080E1B] border border-[#1E2D45] p-3.5 space-y-1">
                <div className="text-slate-400">Peak Horizon & Threshold Margin</div>
                <div className={`text-sm font-semibold font-mono ${congestionTextColor(data.congestion_level)}`}>
                  {peakStep ? `${peakStep.step} at ${peakStep.predicted_utilization_pct.toFixed(1)}%` : 'Insufficient history'}
                </div>
                <p className="text-slate-400 leading-relaxed">
                  {gapToCrit <= 0
                    ? `Exceeds Critical threshold (${data.thresholds.critical}%) by ${Math.abs(gapToCrit).toFixed(1)}%.`
                    : gapToHigh <= 0
                    ? `Exceeds High threshold (${data.thresholds.high}%) by ${Math.abs(gapToHigh).toFixed(1)}% (${gapToCrit.toFixed(1)}% below Critical).`
                    : `Remains ${gapToHigh.toFixed(1)}% below the High threshold (${data.thresholds.high}%).`}
                </p>
              </div>
              <div className="rounded-lg bg-[#080E1B] border border-[#1E2D45] p-3.5 space-y-1">
                <div className="text-slate-400">Model Confidence & Error Band</div>
                <div className="text-sm font-semibold text-cyan-300 font-mono">
                  {m.mae !== null && m.mae !== undefined ? `±${m.mae.toFixed(2)}% typical error (MAE)` : 'Not evaluated'}
                </div>
                <p className="text-slate-400 leading-relaxed">
                  Evaluated on chronological held-out windows to avoid future leakage. Forecasts are advisory estimates—not guaranteed congestion probabilities.
                </p>
              </div>
            </div>
          </Panel>
        );
      })()}
    </div>
  );
}

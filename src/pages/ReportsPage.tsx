import { useEffect, useState } from 'react';
import { Download, FileJson, FileSpreadsheet, Printer } from 'lucide-react';
import { api, triggerDownload } from '../services/api';
import type {
  AnalysisHistoryEvent,
  DatasetInfo,
  HealthResponse,
  ModelMeta,
  ModuleId,
  OverviewData,
  Recommendation,
} from '../types/netra';
import { ErrorBanner, KpiMetric, LoadingState, Panel, congestionTextColor, riskTextColor } from '../components/UiPrimitives';

interface ReportsPayload {
  overview: OverviewData;
  models: ModelMeta[];
  recommendations: {
    dataset_name: string;
    current_utilization_pct: number;
    predicted_peak_utilization_pct: number;
    congestion_level: string;
    link_capacity_mbps: number;
    available_headroom_mbps: number;
    policy_note: string;
    recommendations: Recommendation[];
  };
  history: AnalysisHistoryEvent[];
  datasets: DatasetInfo[];
}

export function ReportsPage({
  refreshTick,
  health,
  onNavigate,
}: {
  refreshTick: number;
  health: HealthResponse | null;
  onNavigate: (id: ModuleId) => void;
}) {
  const [data, setData] = useState<ReportsPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [generatedAt, setGeneratedAt] = useState<string>(() => new Date().toISOString());

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [overview, evaluation, recommendations, hist, ds] = await Promise.all([
        api.overview(),
        api.evaluation(),
        api.recommendations(),
        api.history(20).catch(() => ({ events: [], congestion_history: [] })),
        api.datasets().catch(() => ({ datasets: [] })),
      ]);
      setData({
        overview,
        models: evaluation.models || [],
        recommendations,
        history: hist.events || [],
        datasets: ds.datasets || [],
      });
      setGeneratedAt(new Date().toISOString());
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to compile report data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  if (loading && !data) return <LoadingState message="Compiling executive report and analytics summary..." />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!data || data.overview.empty || !data.overview.kpis) {
    return (
      <Panel title="No Report Data Available" subtitle="Activate or upload a dataset first to generate reports.">
        <button
          onClick={() => onNavigate('datasets')}
          className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg cursor-pointer"
        >
          Open Dataset Center
        </button>
      </Panel>
    );
  }

  const k = data.overview.kpis;
  const ds = data.overview.dataset;
  const clf = data.models.find((m) => m.model_name === 'traffic_classifier');
  const iso = data.models.find((m) => m.model_name === 'anomaly_detector');
  const reg = data.models.find((m) => m.model_name === 'congestion_predictor');

  const highRiskRatio = k.total_flows > 0 ? k.high_risk_flows / k.total_flows : 0;
  const healthStatus =
    k.predicted_congestion_status === 'Critical' || highRiskRatio > 0.2
      ? 'Critical Attention'
      : k.predicted_congestion_status === 'High' || highRiskRatio > 0.1
      ? 'Degraded'
      : k.predicted_congestion_status === 'Moderate' || k.detected_anomalies > 0
      ? 'Guarded'
      : 'Healthy';
  const healthTone =
    healthStatus === 'Critical Attention'
      ? 'rose'
      : healthStatus === 'Degraded'
      ? 'amber'
      : healthStatus === 'Guarded'
      ? 'cyan'
      : 'emerald';

  const policyRecs = data.recommendations.recommendations.filter((r) => r.scope === 'Global Link Policy');
  const topFlowRecs = data.recommendations.recommendations.filter((r) => r.scope !== 'Global Link Policy').slice(0, 6);

  return (
    <div className="space-y-5">
      {/* Export Actions Bar (Hidden when printing) */}
      <Panel
        title="Export & Printable Report Center"
        subtitle="Download verified CSV/JSON snapshots directly from the active SQLite database or print an executive summary"
        className="no-print"
        action={
          <button
            onClick={() => window.print()}
            className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5" />
            Print Report
          </button>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <button
            onClick={() => triggerDownload('/api/export/report.json', 'netra_analysis_report.json')}
            className="flex items-center gap-3 p-3 text-left rounded-lg bg-[#080E1B] hover:bg-[#101B30] border border-[#1E2D45] transition-colors cursor-pointer"
          >
            <FileJson className="w-5 h-5 text-cyan-400 shrink-0" />
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-100">Full Analysis Report</div>
              <div className="text-[11px] text-slate-400 truncate">JSON · Models, KPIs & forecast</div>
            </div>
          </button>
          <button
            onClick={() => triggerDownload('/api/export/flows.csv', 'netra_flows_export.csv')}
            className="flex items-center gap-3 p-3 text-left rounded-lg bg-[#080E1B] hover:bg-[#101B30] border border-[#1E2D45] transition-colors cursor-pointer"
          >
            <FileSpreadsheet className="w-5 h-5 text-emerald-400 shrink-0" />
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-100">All Analyzed Flows</div>
              <div className="text-[11px] text-slate-400 truncate">CSV · {k.total_flows.toLocaleString()} records</div>
            </div>
          </button>
          <button
            onClick={() => triggerDownload('/api/export/recommendations.json', 'netra_recommendations.json')}
            className="flex items-center gap-3 p-3 text-left rounded-lg bg-[#080E1B] hover:bg-[#101B30] border border-[#1E2D45] transition-colors cursor-pointer"
          >
            <Download className="w-5 h-5 text-blue-400 shrink-0" />
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-100">QoS Recommendations</div>
              <div className="text-[11px] text-slate-400 truncate">JSON · Advisory policies</div>
            </div>
          </button>
          <button
            onClick={() => triggerDownload('/api/datasets/sample.csv', 'netra_sample_template.csv')}
            className="flex items-center gap-3 p-3 text-left rounded-lg bg-[#080E1B] hover:bg-[#101B30] border border-[#1E2D45] transition-colors cursor-pointer"
          >
            <FileSpreadsheet className="w-5 h-5 text-amber-300 shrink-0" />
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-100">Sample CSV Template</div>
              <div className="text-[11px] text-slate-400 truncate">CSV · Schema reference</div>
            </div>
          </button>
        </div>
      </Panel>

      {/* Executive Summary Banner */}
      <div className="print-surface rounded-xl bg-[#0D1526] border border-[#1E2D45] p-5">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-3 pb-4 border-b border-[#18253D]">
          <div>
            <div className="text-xs font-mono text-cyan-400 print-muted">NETRA · INTELLIGENT NETWORK ANALYSIS REPORT</div>
            <h2 className="text-lg font-bold text-white mt-1 font-display">
              {ds?.name || 'Active Network Dataset'}
            </h2>
            <p className="text-xs text-slate-400 print-muted mt-1">
              {ds?.is_synthetic ? 'Synthetic demonstration dataset (explicitly labeled)' : 'Uploaded local network dataset'} ·{' '}
              Engine: {health?.engine === 'fastapi-python' ? 'FastAPI + Scikit-learn' : 'Python 3.11 ML Engine'} ·{' '}
              Mode: Advisory only (no network settings modified)
            </p>
          </div>
          <div className="text-xs font-mono text-slate-400 print-muted md:text-right shrink-0">
            <div>Generated: {generatedAt.slice(0, 19).replace('T', ' ')} UTC</div>
            <div>Stored Datasets: {data.datasets.length}</div>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 mt-4">
          <KpiMetric label="Network Health" value={healthStatus} tone={healthTone} subtext={`${(highRiskRatio * 100).toFixed(1)}% high-risk flows`} />
          <KpiMetric label="Total Flows" value={k.total_flows.toLocaleString()} subtext={`${k.total_packets.toLocaleString()} packets`} />
          <KpiMetric label="Traffic Volume" value={`${(k.incoming_mb + k.outgoing_mb).toFixed(1)} MB`} tone="cyan" subtext={`In ${k.incoming_mb.toFixed(1)} · Out ${k.outgoing_mb.toFixed(1)}`} />
          <KpiMetric label="Flagged Anomalies" value={k.detected_anomalies.toLocaleString()} tone={k.detected_anomalies > 0 ? 'amber' : 'emerald'} subtext={`${k.high_risk_flows} high-risk`} />
          <KpiMetric
            label="Congestion Peak"
            value={`${k.predicted_peak_utilization_pct.toFixed(1)}%`}
            tone={k.predicted_congestion_status === 'Critical' ? 'rose' : k.predicted_congestion_status === 'High' ? 'amber' : 'emerald'}
            subtext={`Status: ${k.predicted_congestion_status}`}
          />
        </div>
      </div>

      {/* ML Model Evaluation Summary Table */}
      <Panel
        title="Machine Learning Model Evaluation Summary"
        subtitle="Genuine held-out test metrics from all three trained Python models"
        className="print-surface"
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#1E2D45] text-slate-400">
                <th className="py-2 pr-3 font-medium">Model</th>
                <th className="py-2 pr-3 font-medium">Algorithm</th>
                <th className="py-2 pr-3 font-medium text-right">Train / Test</th>
                <th className="py-2 pr-3 font-medium">Primary Held-Out Test Metrics</th>
                <th className="py-2 font-medium text-right">Last Trained</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#142036]">
              <tr>
                <td className="py-2.5 pr-3 font-medium text-slate-100">Traffic Classifier</td>
                <td className="py-2.5 pr-3 text-slate-300">{clf?.algorithm || 'Random Forest Classifier'}</td>
                <td className="py-2.5 pr-3 font-mono text-right text-slate-300">
                  {clf ? `${clf.train_count} / ${clf.test_count}` : '—'}
                </td>
                <td className="py-2.5 pr-3 font-mono text-cyan-300">
                  {clf?.metrics?.accuracy !== undefined
                    ? `Acc ${(clf.metrics.accuracy * 100).toFixed(2)}% · F1 ${(clf.metrics.f1_score * 100).toFixed(2)}% · Prec ${(clf.metrics.precision * 100).toFixed(2)}% · Rec ${(clf.metrics.recall * 100).toFixed(2)}%`
                    : 'Not trained'}
                </td>
                <td className="py-2.5 font-mono text-right text-slate-400">
                  {clf?.trained_at ? clf.trained_at.slice(0, 16).replace('T', ' ') : '—'}
                </td>
              </tr>
              <tr>
                <td className="py-2.5 pr-3 font-medium text-slate-100">Anomaly Detector</td>
                <td className="py-2.5 pr-3 text-slate-300">{iso?.algorithm || 'Isolation Forest'}</td>
                <td className="py-2.5 pr-3 font-mono text-right text-slate-300">
                  {iso ? `${iso.train_count} / ${iso.test_count}` : '—'}
                </td>
                <td className="py-2.5 pr-3 font-mono text-amber-300">
                  {iso?.metrics?.f1_score !== null && iso?.metrics?.f1_score !== undefined
                    ? `F1 ${(iso.metrics.f1_score * 100).toFixed(2)}% · FPR ${((iso.metrics.false_positive_rate ?? 0) * 100).toFixed(2)}% · Thr ${iso.metrics.threshold ?? '—'}`
                    : `${iso?.metrics?.flagged_count_total ?? 0} flagged outliers (unlabeled dataset)`}
                </td>
                <td className="py-2.5 font-mono text-right text-slate-400">
                  {iso?.trained_at ? iso.trained_at.slice(0, 16).replace('T', ' ') : '—'}
                </td>
              </tr>
              <tr>
                <td className="py-2.5 pr-3 font-medium text-slate-100">Congestion Predictor</td>
                <td className="py-2.5 pr-3 text-slate-300">{reg?.algorithm || 'Random Forest Regressor'}</td>
                <td className="py-2.5 pr-3 font-mono text-right text-slate-300">
                  {reg ? `${reg.train_count} / ${reg.test_count}` : '—'}
                </td>
                <td className="py-2.5 pr-3 font-mono text-emerald-400">
                  {reg?.metrics?.mae !== null && reg?.metrics?.mae !== undefined
                    ? `MAE ${reg.metrics.mae.toFixed(3)}% · RMSE ${reg.metrics.rmse?.toFixed(3) ?? '—'}% · R² ${reg.metrics.r2?.toFixed(4) ?? '—'}`
                    : 'Not trained'}
                </td>
                <td className="py-2.5 font-mono text-right text-slate-400">
                  {reg?.trained_at ? reg.trained_at.slice(0, 16).replace('T', ' ') : '—'}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Recommendations Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel
          title="QoS Link Policies (Advisory)"
          subtitle={`Link ${data.recommendations.link_capacity_mbps.toFixed(0)} Mbps · Headroom ${data.recommendations.available_headroom_mbps.toFixed(1)} Mbps · ${data.recommendations.congestion_level}`}
          className="lg:col-span-6 print-surface"
        >
          <div className="divide-y divide-[#142036] text-xs">
            {policyRecs.map((r) => (
              <div key={r.id} className="py-3 first:pt-0 last:pb-0 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-100">{r.category}</span>
                  <span className={`font-mono text-[11px] ${congestionTextColor(data.recommendations.congestion_level)}`}>
                    {r.bandwidth_suggestion}
                  </span>
                </div>
                <div className="text-slate-200">{r.action}</div>
                <div className="text-slate-400 print-muted">{r.explanation}</div>
              </div>
            ))}
          </div>
        </Panel>

        <Panel
          title="Top Flow Advisories"
          subtitle="Highest-risk flows prioritized for analyst review"
          className="lg:col-span-6 print-surface"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-1.5 pr-2 font-medium">Flow</th>
                  <th className="py-1.5 pr-2 font-medium">Category</th>
                  <th className="py-1.5 pr-2 font-medium">Priority</th>
                  <th className="py-1.5 font-medium text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {topFlowRecs.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2 pr-2 font-mono text-slate-200 whitespace-nowrap">{r.scope}</td>
                    <td className="py-2 pr-2 text-slate-300">{r.category.replace(' Traffic', '')}</td>
                    <td className="py-2 pr-2 text-cyan-300">{r.priority}</td>
                    <td className={`py-2 font-medium text-right ${riskTextColor(r.risk_level)}`}>{r.risk_level}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      {/* Analysis & Processing Audit History */}
      <Panel
        title="Analysis & Processing History"
        subtitle="Recent dataset uploads, retraining events, threshold updates, and monitoring sessions"
        className="print-surface"
      >
        {data.history.length === 0 ? (
          <p className="text-xs text-slate-400">No historical analysis events recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2 pr-3 font-medium">Timestamp (UTC)</th>
                  <th className="py-2 pr-3 font-medium">Event Type</th>
                  <th className="py-2 font-medium">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {data.history.slice(0, 15).map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2 pr-3 font-mono text-slate-400 whitespace-nowrap">{ev.created_at.slice(0, 19).replace('T', ' ')}</td>
                    <td className="py-2 pr-3 font-mono text-cyan-300 whitespace-nowrap">{ev.event_type.replace('_', ' ')}</td>
                    <td className="py-2 text-slate-200">{ev.summary}</td>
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

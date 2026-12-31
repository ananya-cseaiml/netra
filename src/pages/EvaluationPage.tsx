import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { AnalysisHistoryEvent, DatasetInfo, ModelMeta } from '../types/netra';
import { ErrorBanner, KpiMetric, LoadingState, Panel, formatTimeShort } from '../components/UiPrimitives';

const tooltipStyle = { backgroundColor: '#0A111F', border: '1px solid #24344F', borderRadius: '8px', color: '#E2E8F0', fontSize: '12px' };

export function EvaluationPage({
  refreshTick,
  onTrained,
}: {
  refreshTick: number;
  onTrained: () => void;
}) {
  const [data, setData] = useState<{
    models: ModelMeta[];
    windows: Array<any>;
    active_dataset: DatasetInfo | null;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [historyEvents, setHistoryEvents] = useState<AnalysisHistoryEvent[]>([]);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [ev, hist] = await Promise.all([
        api.evaluation(),
        api.history(12).catch(() => ({ events: [], congestion_history: [] })),
      ]);
      setData(ev);
      setHistoryEvents(hist.events);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load model evaluation metrics.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  const handleRetrain = async () => {
    setTraining(true);
    setError(null);
    setNotice(null);
    try {
      await api.trainModels();
      setNotice('All three ML models were retrained on disjoint train/test splits and saved to disk.');
      await load();
      onTrained();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Model retraining failed.');
    } finally {
      setTraining(false);
    }
  };

  if (loading && !data) return <LoadingState message="Loading real ML evaluation reports..." />;
  if (error && !data) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return null;

  const clf = data.models.find((m) => m.model_name === 'traffic_classifier');
  const iso = data.models.find((m) => m.model_name === 'anomaly_detector');
  const reg = data.models.find((m) => m.model_name === 'congestion_predictor');

  const cm: number[][] = clf?.metrics?.confusion_matrix || [];
  const classes: string[] = clf?.metrics?.classes || [];
  const report: Array<any> = clf?.metrics?.classification_report || [];
  const importances: Array<{ feature: string; importance: number }> = clf?.metrics?.feature_importances || [];
  const chartWindows = data.windows.map((w) => ({
    label: formatTimeShort(w.timestamp),
    actual: w.utilization_pct,
    predicted: w.predicted_utilization_pct,
  }));

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} />}
      {notice && (
        <div className="rounded-lg bg-emerald-950/35 border border-emerald-500/35 px-4 py-2.5 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {/* Model Provenance Summary */}
      <Panel
        title="Model Training Status & Provenance"
        subtitle={
          data.active_dataset
            ? `Active dataset: ${data.active_dataset.name} (${data.active_dataset.is_synthetic ? 'Synthetic Demo' : 'Uploaded Dataset'})`
            : 'No active dataset'
        }
        action={
          <button
            onClick={handleRetrain}
            disabled={training}
            className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${training ? 'animate-spin' : ''}`} />
            {training ? 'Retraining...' : 'Retrain All Models'}
          </button>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#1E2D45] text-slate-400">
                <th className="py-2 pr-3 font-medium">Model</th>
                <th className="py-2 pr-3 font-medium">Algorithm</th>
                <th className="py-2 pr-3 font-medium">Version</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 pr-3 font-medium text-right">Train</th>
                <th className="py-2 pr-3 font-medium text-right">Test</th>
                <th className="py-2 pr-3 font-medium">Artifact</th>
                <th className="py-2 font-medium">Last Trained</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#142036]">
              {data.models.map((m) => (
                <tr key={m.model_name}>
                  <td className="py-2.5 pr-3 font-medium text-slate-100 capitalize">{m.model_name.replace('_', ' ')}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{m.algorithm}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-400">{m.version}</td>
                  <td className={`py-2.5 pr-3 capitalize ${m.status === 'trained' ? 'text-emerald-400' : 'text-amber-300'}`}>{m.status}</td>
                  <td className="py-2.5 pr-3 font-mono text-right text-slate-200">{m.train_count}</td>
                  <td className="py-2.5 pr-3 font-mono text-right text-slate-200">{m.test_count}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-400 whitespace-nowrap">
                    {m.artifact_name ? `${m.artifact_name} (${m.artifact_size_kb ?? 0} KB)` : '—'}
                  </td>
                  <td className="py-2.5 font-mono text-slate-400">{m.trained_at ? m.trained_at.slice(0, 19).replace('T', ' ') : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Model Comparison Summary */}
      {(() => {
        const clfF1 = clf?.metrics?.f1_score !== undefined && clf?.metrics?.f1_score !== null ? Number((clf.metrics.f1_score * 100).toFixed(1)) : null;
        const isoF1 = iso?.metrics?.f1_score !== undefined && iso?.metrics?.f1_score !== null ? Number((iso.metrics.f1_score * 100).toFixed(1)) : null;
        const regR2 = reg?.metrics?.r2 !== undefined && reg?.metrics?.r2 !== null ? Number((Math.max(0, Math.min(1, reg.metrics.r2)) * 100).toFixed(1)) : null;
        const cmpData = [
          {
            model: 'RF Classifier',
            score: clfF1 ?? 0,
            metric: 'Weighted F1 (%)',
          },
          {
            model: 'Isolation Forest',
            score: isoF1 ?? 0,
            metric: 'Detection F1 (%)',
          },
          {
            model: 'RF Regressor',
            score: regR2 ?? 0,
            metric: 'Explained Var R² (%)',
          },
        ];

        return (
          <Panel
            title="ML Model Laboratory — Cross-Model Comparison"
            subtitle="Side-by-side comparison of genuine held-out test performance across NETRA's three distinct ML tasks"
          >
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
              <div className="lg:col-span-5 h-[200px] w-full">
                <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
                  <BarChart data={cmpData} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                    <XAxis dataKey="model" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} unit="%" />
                    <Tooltip contentStyle={tooltipStyle} />
                    <Bar dataKey="score" name="Held-Out Score (%)" fill="#22D3EE" radius={[5, 5, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="lg:col-span-7 overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-[#1E2D45] text-slate-400">
                      <th className="py-2 pr-3 font-medium">Model</th>
                      <th className="py-2 pr-3 font-medium">Task</th>
                      <th className="py-2 pr-3 font-medium">Key Metric</th>
                      <th className="py-2 font-medium text-right">Error / Trade-off</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#142036]">
                    <tr>
                      <td className="py-2.5 pr-3 font-medium text-slate-100 whitespace-nowrap">Random Forest Classifier</td>
                      <td className="py-2.5 pr-3 text-slate-300">3-Class Traffic Category</td>
                      <td className="py-2.5 pr-3 font-mono text-cyan-300">{clfF1 !== null ? `F1 ${clfF1}%` : '—'}</td>
                      <td className="py-2.5 font-mono text-right text-slate-400">
                        {clf?.metrics?.accuracy !== undefined ? `Acc ${(clf.metrics.accuracy * 100).toFixed(1)}%` : '—'}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2.5 pr-3 font-medium text-slate-100 whitespace-nowrap">Isolation Forest</td>
                      <td className="py-2.5 pr-3 text-slate-300">Unsupervised Outlier Detection</td>
                      <td className="py-2.5 pr-3 font-mono text-amber-300">{isoF1 !== null ? `F1 ${isoF1}%` : 'Unlabeled'}</td>
                      <td className="py-2.5 font-mono text-right text-slate-400">
                        {iso?.metrics?.false_positive_rate !== null && iso?.metrics?.false_positive_rate !== undefined
                          ? `FPR ${(iso.metrics.false_positive_rate * 100).toFixed(2)}%`
                          : 'N/A'}
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2.5 pr-3 font-medium text-slate-100 whitespace-nowrap">Random Forest Regressor</td>
                      <td className="py-2.5 pr-3 text-slate-300">Chronological Congestion Forecast</td>
                      <td className="py-2.5 pr-3 font-mono text-emerald-400">
                        {reg?.metrics?.r2 !== null && reg?.metrics?.r2 !== undefined ? `R² ${reg.metrics.r2.toFixed(3)}` : '—'}
                      </td>
                      <td className="py-2.5 font-mono text-right text-slate-400">
                        {reg?.metrics?.mae !== null && reg?.metrics?.mae !== undefined
                          ? `MAE ${reg.metrics.mae.toFixed(2)}% · RMSE ${reg.metrics.rmse?.toFixed(2) ?? '—'}%`
                          : '—'}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </Panel>
        );
      })()}

      {/* 1. Traffic Classification Evaluation */}
      <Panel title="Traffic Classification — Random Forest Classifier" subtitle="Calculated exclusively on held-out 20% stratified test split">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-5">
          <KpiMetric label="Accuracy" value={clf?.metrics?.accuracy !== undefined ? `${(clf.metrics.accuracy * 100).toFixed(2)}%` : '—'} tone="cyan" />
          <KpiMetric label="Weighted Precision" value={clf?.metrics?.precision !== undefined ? `${(clf.metrics.precision * 100).toFixed(2)}%` : '—'} />
          <KpiMetric label="Weighted Recall" value={clf?.metrics?.recall !== undefined ? `${(clf.metrics.recall * 100).toFixed(2)}%` : '—'} />
          <KpiMetric label="Weighted F1-Score" value={clf?.metrics?.f1_score !== undefined ? `${(clf.metrics.f1_score * 100).toFixed(2)}%` : '—'} tone="emerald" />
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-6">
            <div className="text-xs font-medium text-slate-300 mb-2">Per-Class Classification Report</div>
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2 pr-2 font-medium">Category</th>
                  <th className="py-2 px-2 font-medium text-right">Precision</th>
                  <th className="py-2 px-2 font-medium text-right">Recall</th>
                  <th className="py-2 px-2 font-medium text-right">F1</th>
                  <th className="py-2 pl-2 font-medium text-right">Support</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {report.map((row) => (
                  <tr key={row.label}>
                    <td className="py-2 pr-2 text-slate-200">{row.label.replace(' Traffic', '')}</td>
                    <td className="py-2 px-2 font-mono text-right text-slate-300">{(row.precision * 100).toFixed(1)}%</td>
                    <td className="py-2 px-2 font-mono text-right text-slate-300">{(row.recall * 100).toFixed(1)}%</td>
                    <td className="py-2 px-2 font-mono text-right text-cyan-300">{(row.f1_score * 100).toFixed(1)}%</td>
                    <td className="py-2 pl-2 font-mono text-right text-slate-400">{row.support}</td>
                  </tr>
                ))}
              </tbody>
            </table>

            {cm.length > 0 && (
              <div className="mt-4">
                <div className="text-xs font-medium text-slate-300 mb-2">Confusion Matrix</div>
                <div className="grid grid-cols-3 gap-1.5 max-w-xs">
                  {cm.flatMap((row, r) =>
                    row.map((val, c) => (
                      <div
                        key={`${r}-${c}`}
                        className={`rounded-md py-2 text-center font-mono text-xs font-semibold ${
                          r === c ? 'bg-cyan-500/25 text-cyan-200 border border-cyan-500/30' : 'bg-[#121D33] text-slate-300 border border-[#1E2D45]'
                        }`}
                        title={`Actual: ${classes[r]} / Predicted: ${classes[c]}`}
                      >
                        {val}
                      </div>
                    )),
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="lg:col-span-6">
            <div className="text-xs font-medium text-slate-300 mb-2">Feature Importances (Gini Reduction)</div>
            <div className="h-[220px] w-full">
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
                <BarChart data={importances} layout="vertical" margin={{ top: 0, right: 12, left: 28, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#18253D" horizontal={false} />
                  <XAxis type="number" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="feature" tick={{ fill: '#CBD5E1', fontSize: 10 }} width={95} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Bar dataKey="importance" name="Importance" fill="#3B82F6" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </Panel>

      {/* 2. Anomaly Detection Evaluation */}
      <Panel title="Anomaly Detection — Isolation Forest" subtitle={iso?.metrics?.ground_truth_source || 'Fitted strictly on normal training flows'}>
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
          <KpiMetric label="Precision" value={iso?.metrics?.precision !== null && iso?.metrics?.precision !== undefined ? `${(iso.metrics.precision * 100).toFixed(1)}%` : 'N/A'} />
          <KpiMetric label="Recall" value={iso?.metrics?.recall !== null && iso?.metrics?.recall !== undefined ? `${(iso.metrics.recall * 100).toFixed(1)}%` : 'N/A'} />
          <KpiMetric label="F1-Score" value={iso?.metrics?.f1_score !== null && iso?.metrics?.f1_score !== undefined ? `${(iso.metrics.f1_score * 100).toFixed(1)}%` : 'N/A'} tone="cyan" />
          <KpiMetric label="False-Positive Rate" value={iso?.metrics?.false_positive_rate !== null && iso?.metrics?.false_positive_rate !== undefined ? `${(iso.metrics.false_positive_rate * 100).toFixed(2)}%` : 'N/A'} tone="amber" />
        </div>
        <div className="h-[200px] w-full">
          <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
            <BarChart data={iso?.metrics?.score_histogram || []} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
              <XAxis dataKey="range" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip contentStyle={tooltipStyle} />
              <Bar dataKey="count" name="Flows" fill="#22D3EE" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </Panel>

      {/* 3. Congestion Prediction Evaluation */}
      <Panel title="Congestion Prediction — Random Forest Regressor" subtitle={reg?.metrics?.chronological_split || 'Chronological train/test separation'}>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-4">
          <KpiMetric label="MAE (Mean Absolute Error)" value={reg?.metrics?.mae !== null && reg?.metrics?.mae !== undefined ? `${reg.metrics.mae.toFixed(3)}%` : '—'} tone="cyan" />
          <KpiMetric label="RMSE (Root Mean Sq. Error)" value={reg?.metrics?.rmse !== null && reg?.metrics?.rmse !== undefined ? `${reg.metrics.rmse.toFixed(3)}%` : '—'} />
          <KpiMetric label="R² Score (Test)" value={reg?.metrics?.r2 !== null && reg?.metrics?.r2 !== undefined ? reg.metrics.r2.toFixed(4) : '—'} tone="emerald" />
        </div>
        <div className="h-[230px] w-full">
          <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
            <LineChart data={chartWindows} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
              <XAxis dataKey="label" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={22} />
              <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip contentStyle={tooltipStyle} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Line type="monotone" dataKey="actual" name="Actual (%)" stroke="#22D3EE" strokeWidth={2} dot={false} />
              <Line type="monotone" dataKey="predicted" name="Predicted (%)" stroke="#F59E0B" strokeWidth={2} strokeDasharray="4 4" dot={false} connectNulls />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </Panel>

      {/* 4. Persisted Analysis History */}
      <Panel title="Analysis & Training History (SQLite)" subtitle="Audit log of dataset uploads, retraining runs, sensitivity updates, and monitoring sessions">
        {historyEvents.length === 0 ? (
          <p className="text-xs text-slate-400">No analysis events logged yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2 pr-3 font-medium">Timestamp</th>
                  <th className="py-2 pr-3 font-medium">Event</th>
                  <th className="py-2 font-medium">Summary</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {historyEvents.map((ev) => (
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

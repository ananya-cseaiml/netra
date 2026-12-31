import React, { useEffect, useRef, useState } from 'react';
import { Download, Upload } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, triggerDownload } from '../services/api';
import type { ModelMeta, ModuleId, NetworkFlow } from '../types/netra';
import { ErrorBanner, KpiMetric, LoadingState, Panel, formatTimeShort } from '../components/UiPrimitives';

const COLORS = ['#3B82F6', '#06B6D4', '#818CF8'];
const tooltipStyle = { backgroundColor: '#0A111F', border: '1px solid #24344F', borderRadius: '8px', color: '#E2E8F0', fontSize: '12px' };

export function ClassificationPage({
  refreshTick,
  onDatasetChanged,
  onNavigate,
}: {
  refreshTick: number;
  onDatasetChanged?: () => void;
  onNavigate?: (id: ModuleId) => void;
}) {
  const [data, setData] = useState<{
    model: ModelMeta | null;
    metrics: Record<string, any>;
    distribution: Array<{ name: string; value: number; avg_bps: number; avg_dur: number }>;
    history: NetworkFlow[];
    label_mapping_rules: Array<{ category: string; mapped_labels: string }>;
    is_synthetic: boolean;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  // Interactive flow classifier probe
  const [probe, setProbe] = useState({
    flow_duration: 18.5,
    fwd_packets: 42,
    bwd_packets: 195,
    total_bytes: 215000,
    avg_packet_size: 907,
    bytes_per_sec: 11621,
    packets_per_sec: 12.8,
    protocol: 'QUIC',
    iat_mean: 26.0,
  });
  const [prediction, setPrediction] = useState<{
    predicted_category: string;
    probabilities: Record<string, number>;
    confidence: number;
  } | null>(null);
  const [predicting, setPredicting] = useState(false);
  const [inferenceLog, setInferenceLog] = useState<Array<{
    id: string;
    input: Record<string, any>;
    output: { predicted_category: string; probabilities: Record<string, number>; confidence: number };
    created_at: string;
  }>>([]);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [cls, preds] = await Promise.all([
        api.classification(),
        api.predictions(12).catch(() => ({ predictions: [] })),
      ]);
      setData(cls);
      setInferenceLog(preds.predictions);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load traffic classification data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  const handlePredict = async (e: React.FormEvent) => {
    e.preventDefault();
    setPredicting(true);
    setError(null);
    try {
      const res = await api.predictFlow(probe);
      setPrediction(res);
      const preds = await api.predictions(12).catch(() => ({ predictions: [] }));
      setInferenceLog(preds.predictions);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Classification failed.');
    } finally {
      setPredicting(false);
    }
  };

  const handleCsvUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError(null);
    setUploadNotice(null);
    try {
      const res = await api.uploadDataset(file);
      setUploadNotice(
        `Analyzed "${res.name}" (${res.stats?.cleaned_rows ?? res.stats?.flows_extracted ?? 0} valid flows). Random Forest Classifier retrained on the updated dataset.`,
      );
      await load();
      onDatasetChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CSV upload and classification failed.');
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  if (loading && !data) return <LoadingState message="Loading Random Forest Classifier results..." />;
  if (error && !data) return <ErrorBanner message={error} onRetry={load} />;
  if (!data) return null;

  const m = data.metrics || {};
  const cm: number[][] = m.confusion_matrix || [];
  const classes: string[] = m.classes || ['Interactive Traffic', 'Streaming Traffic', 'File Transfer Traffic'];

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} />}
      {uploadNotice && (
        <div className="rounded-lg bg-emerald-950/35 border border-emerald-500/35 px-4 py-2.5 text-xs text-emerald-200">
          {uploadNotice}
        </div>
      )}

      {/* Direct CSV Upload & Batch Classification Bar */}
      <Panel
        title="Upload & Classify Traffic CSV"
        subtitle="Upload a NETRA, CIC-IDS2017, or ISCX VPN-nonVPN CSV (or PCAP) directly to classify flows into Interactive, Streaming, and File Transfer"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => triggerDownload('/api/datasets/sample.csv', 'netra_sample_template.csv')}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-cyan-200 bg-[#152038] hover:bg-[#1C2B4A] border border-[#24344F] rounded-lg whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Sample CSV
            </button>
            <input
              ref={fileRef}
              type="file"
              accept=".csv,.pcap,.pcapng"
              onChange={handleCsvUpload}
              className="hidden"
              id="cls-csv-upload"
            />
            <label
              htmlFor="cls-csv-upload"
              className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                uploading ? 'opacity-60 pointer-events-none' : ''
              }`}
            >
              <Upload className="w-3.5 h-3.5" />
              {uploading ? 'Uploading & Classifying...' : 'Upload Traffic CSV'}
            </label>
          </div>
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <span>
            Automatic preprocessing validates numeric features, imputes missing values, removes duplicates, and retrains the Random Forest Classifier on an 80/20 split.
          </span>
          {onNavigate && (
            <button
              type="button"
              onClick={() => onNavigate('datasets')}
              className="text-cyan-400 hover:underline whitespace-nowrap cursor-pointer"
            >
              Open Dataset Center →
            </button>
          )}
        </div>
      </Panel>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <KpiMetric label="Test Accuracy" value={m.accuracy !== undefined ? `${(m.accuracy * 100).toFixed(1)}%` : '—'} tone="cyan" subtext="Held-out 20% split" />
        <KpiMetric label="Weighted Precision" value={m.precision !== undefined ? `${(m.precision * 100).toFixed(1)}%` : '—'} subtext="Macro/weighted test score" />
        <KpiMetric label="Weighted Recall" value={m.recall !== undefined ? `${(m.recall * 100).toFixed(1)}%` : '—'} subtext="Disjoint test set" />
        <KpiMetric label="Weighted F1-Score" value={m.f1_score !== undefined ? `${(m.f1_score * 100).toFixed(1)}%` : '—'} tone="emerald" subtext={data.is_synthetic ? 'On synthetic demo data' : 'On uploaded dataset'} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Distribution */}
        <Panel title="Predicted Traffic Distribution" subtitle="Flow counts across the 3 NETRA traffic categories" className="lg:col-span-5">
          <div className="h-[240px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <BarChart data={data.distribution} margin={{ top: 10, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="value" name="Flows" radius={[6, 6, 0, 0]}>
                  {data.distribution.map((_, idx) => (
                    <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        {/* Confusion Matrix */}
        <Panel title="Confusion Matrix (Test Set)" subtitle="Rows = actual category · Columns = predicted category" className="lg:col-span-7">
          {cm.length === 3 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-xs border-collapse">
                <thead>
                  <tr>
                    <th className="py-2 pr-3 text-left text-slate-400 font-medium">Actual \ Predicted</th>
                    {classes.map((c) => (
                      <th key={c} className="py-2 px-3 text-center text-slate-300 font-medium">{c.replace(' Traffic', '')}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {cm.map((row, ri) => {
                    const rowMax = Math.max(1, ...row);
                    return (
                      <tr key={ri}>
                        <td className="py-3 pr-3 font-medium text-slate-300 whitespace-nowrap">{classes[ri].replace(' Traffic', '')}</td>
                        {row.map((val, ci) => {
                          const intensity = Math.min(0.85, 0.08 + (val / rowMax) * 0.65);
                          const bg = ri === ci ? `rgba(6, 182, 212, ${intensity})` : val > 0 ? `rgba(239, 68, 68, ${Math.min(0.55, 0.1 + val / (rowMax * 2))})` : 'rgba(15, 23, 42, 0.5)';
                          return (
                            <td key={ci} className="p-1.5">
                              <div className="rounded-lg py-3 text-center font-mono text-sm font-semibold text-white" style={{ backgroundColor: bg }}>
                                {val}
                              </div>
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-sm text-slate-400 py-8 text-center">Train the classifier to view its test confusion matrix.</p>
          )}
        </Panel>
      </div>

      {/* Live Single-Flow Classifier Tester */}
      <Panel
        title="Test Single Flow Classification"
        subtitle="Send extracted flow features to the trained Python Random Forest Classifier (results persist in SQLite)"
        action={
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              onClick={() => setProbe({ flow_duration: 1.4, fwd_packets: 12, bwd_packets: 15, total_bytes: 5800, avg_packet_size: 215, bytes_per_sec: 4142, packets_per_sec: 19.3, protocol: 'TLS', iat_mean: 52.0 })}
              className="px-2.5 py-1 text-[11px] text-slate-300 bg-[#152038] hover:bg-[#1C2B4A] rounded-md cursor-pointer"
            >
              Interactive Sample
            </button>
            <button
              type="button"
              onClick={() => setProbe({ flow_duration: 24.5, fwd_packets: 52, bwd_packets: 220, total_bytes: 256000, avg_packet_size: 941, bytes_per_sec: 10449, packets_per_sec: 11.1, protocol: 'QUIC', iat_mean: 28.0 })}
              className="px-2.5 py-1 text-[11px] text-slate-300 bg-[#152038] hover:bg-[#1C2B4A] rounded-md cursor-pointer"
            >
              Streaming Sample
            </button>
            <button
              type="button"
              onClick={() => setProbe({ flow_duration: 11.2, fwd_packets: 110, bwd_packets: 340, total_bytes: 612000, avg_packet_size: 1360, bytes_per_sec: 54642, packets_per_sec: 40.2, protocol: 'FTP', iat_mean: 9.5 })}
              className="px-2.5 py-1 text-[11px] text-slate-300 bg-[#152038] hover:bg-[#1C2B4A] rounded-md cursor-pointer"
            >
              File Transfer Sample
            </button>
          </div>
        }
      >
        <form onSubmit={handlePredict} className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          {[
            { key: 'flow_duration', label: 'Duration (s)' },
            { key: 'fwd_packets', label: 'Fwd Packets' },
            { key: 'bwd_packets', label: 'Bwd Packets' },
            { key: 'total_bytes', label: 'Total Bytes' },
            { key: 'avg_packet_size', label: 'Avg Packet (B)' },
            { key: 'bytes_per_sec', label: 'Bytes / sec' },
            { key: 'packets_per_sec', label: 'Packets / sec' },
            { key: 'iat_mean', label: 'Mean IAT (ms)' },
          ].map((field) => (
            <div key={field.key}>
              <label className="block text-[11px] text-slate-400 mb-1">{field.label}</label>
              <input
                type="number"
                step="any"
                value={(probe as any)[field.key]}
                onChange={(e) => setProbe({ ...probe, [field.key]: Number(e.target.value) })}
                className="w-full px-2.5 py-1.5 text-xs font-mono bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
          ))}
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Protocol</label>
            <select
              value={probe.protocol}
              onChange={(e) => setProbe({ ...probe, protocol: e.target.value })}
              className="w-full px-2.5 py-1.5 text-xs bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              {['TCP', 'UDP', 'TLS', 'QUIC', 'DNS', 'SSH', 'FTP', 'ICMP'].map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </select>
          </div>
          <div className="flex items-end">
            <button
              type="submit"
              disabled={predicting}
              className="w-full px-4 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors cursor-pointer disabled:opacity-60"
            >
              {predicting ? 'Classifying...' : 'Classify Flow'}
            </button>
          </div>
        </form>

        {prediction && (
          <div className="mt-4 pt-4 border-t border-[#1A2740] grid grid-cols-1 md:grid-cols-2 gap-4 items-center">
            <div>
              <div className="text-xs text-slate-400">Predicted Category</div>
              <div className="text-lg font-semibold text-cyan-300 mt-0.5">{prediction.predicted_category}</div>
              <div className="text-xs text-slate-400 mt-1">
                Model confidence: <span className="font-mono text-slate-200">{(prediction.confidence * 100).toFixed(1)}%</span>
              </div>
            </div>
            <div className="space-y-2">
              {Object.entries(prediction.probabilities).map(([lbl, pr]) => (
                <div key={lbl}>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="text-slate-300">{lbl}</span>
                    <span className="font-mono text-slate-200">{(pr * 100).toFixed(1)}%</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-[#152038] overflow-hidden">
                    <div className="h-full bg-gradient-to-r from-blue-600 to-cyan-400" style={{ width: `${Math.max(2, pr * 100)}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
        {inferenceLog.length > 0 && (
          <div className="mt-4 pt-4 border-t border-[#1A2740]">
            <div className="text-xs font-medium text-slate-300 mb-2">Saved Manual Inference Log (SQLite)</div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#1E2D45] text-slate-400">
                    <th className="py-1.5 pr-3 font-medium">Time</th>
                    <th className="py-1.5 pr-3 font-medium">Proto</th>
                    <th className="py-1.5 pr-3 font-medium text-right">Duration (s)</th>
                    <th className="py-1.5 pr-3 font-medium text-right">Avg Pkt (B)</th>
                    <th className="py-1.5 pr-3 font-medium">Predicted Category</th>
                    <th className="py-1.5 font-medium text-right">Confidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#142036]">
                  {inferenceLog.slice(0, 6).map((item) => (
                    <tr key={item.id}>
                      <td className="py-1.5 pr-3 font-mono text-slate-400">{formatTimeShort(item.created_at)}</td>
                      <td className="py-1.5 pr-3 font-mono text-cyan-300">{String(item.input.protocol || 'TCP')}</td>
                      <td className="py-1.5 pr-3 font-mono text-right text-slate-300">{Number(item.input.flow_duration || 0).toFixed(1)}</td>
                      <td className="py-1.5 pr-3 font-mono text-right text-slate-300">{Number(item.input.avg_packet_size || 0).toFixed(0)}</td>
                      <td className="py-1.5 pr-3 text-slate-100">{item.output.predicted_category}</td>
                      <td className="py-1.5 font-mono text-right text-cyan-300">{(item.output.confidence * 100).toFixed(1)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </Panel>

      {/* Mapping Rules + History */}
      <Panel title="Documented Label Mapping Rules" subtitle="How original ISCX VPN-nonVPN 2016 / CIC-IDS2017 labels map to the 3 NETRA categories">
        <div className="divide-y divide-[#142036] text-xs">
          {data.label_mapping_rules.map((r) => (
            <div key={r.category} className="py-2.5 flex flex-col sm:flex-row sm:items-center gap-1 sm:gap-4">
              <div className="w-48 font-medium text-cyan-300 shrink-0">{r.category}</div>
              <div className="text-slate-300">{r.mapped_labels}</div>
            </div>
          ))}
        </div>
      </Panel>

      <Panel title="Recent Classification History" subtitle="Sample of latest flows classified by the Random Forest model">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#1E2D45] text-slate-400">
                <th className="py-2 pr-3 font-medium">Time</th>
                <th className="py-2 pr-3 font-medium">Source → Destination</th>
                <th className="py-2 pr-3 font-medium">Proto</th>
                <th className="py-2 pr-3 font-medium text-right">Avg Pkt (B)</th>
                <th className="py-2 pr-3 font-medium text-right">Duration (s)</th>
                <th className="py-2 pr-3 font-medium">Predicted Category</th>
                <th className="py-2 font-medium text-right">Top Prob</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#142036]">
              {data.history.slice(0, 15).map((h) => {
                const topProb = h.probabilities ? Math.max(...Object.values(h.probabilities)) : 0;
                return (
                  <tr key={h.id} className="hover:bg-[#111D33]/60">
                    <td className="py-2 pr-3 font-mono text-slate-400">{formatTimeShort(h.timestamp)}</td>
                    <td className="py-2 pr-3 font-mono text-slate-200 whitespace-nowrap">{h.src_ip} → {h.dst_ip}</td>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{h.protocol}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-300">{h.avg_packet_size.toFixed(0)}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-300">{h.flow_duration.toFixed(2)}</td>
                    <td className="py-2 pr-3 text-slate-200">{h.predicted_category}</td>
                    <td className="py-2 font-mono text-right text-cyan-300">{(topProb * 100).toFixed(1)}%</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

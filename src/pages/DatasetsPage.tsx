import React, { useEffect, useRef, useState } from 'react';
import { Check, Download, Eye, Plus, Trash2, Upload } from 'lucide-react';
import { api, triggerDownload } from '../services/api';
import type { AnalysisHistoryEvent, DatasetInfo, NetworkFlow } from '../types/netra';
import { ConfirmModal } from '../components/ConfirmModal';
import { ErrorBanner, LoadingState, Panel, formatBytes } from '../components/UiPrimitives';

export function DatasetsPage({
  refreshTick,
  onDatasetChanged,
}: {
  refreshTick: number;
  onDatasetChanged: () => void;
}) {
  const [datasets, setDatasets] = useState<DatasetInfo[]>([]);
  const [processingHistory, setProcessingHistory] = useState<AnalysisHistoryEvent[]>([]);
  const [preview, setPreview] = useState<{ dataset: DatasetInfo; preview: NetworkFlow[] } | null>(null);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [uploadReport, setUploadReport] = useState<any | null>(null);
  const [dragging, setDragging] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<DatasetInfo | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, hist] = await Promise.all([
        api.datasets(),
        api.history(20).catch(() => ({ events: [], congestion_history: [] })),
      ]);
      if (!Array.isArray(res?.datasets)) {
        throw new Error('Unexpected response format from /api/datasets (missing datasets list).');
      }
      setDatasets(res.datasets);
      const events = Array.isArray(hist?.events) ? hist.events : [];
      setProcessingHistory(
        events.filter(
          (ev) => typeof ev?.event_type === 'string' && (ev.event_type.startsWith('dataset_') || ev.event_type === 'upload'),
        ),
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load datasets.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [refreshTick]);

  const processFile = async (file: File) => {
    setUploading(true);
    setError(null);
    setFeedback(null);
    setUploadReport(null);
    try {
      const res = await api.uploadDataset(file);
      setUploadReport(res);
      const count = res?.stats?.cleaned_rows ?? res?.stats?.flows_extracted ?? 0;
      setFeedback(
        `Uploaded "${res?.name || file.name}" (${count} valid flows). All three ML models were retrained automatically.`,
      );
      await load();
      onDatasetChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Dataset upload failed.');
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    await processFile(file);
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (!file) return;
    await processFile(file);
  };

  const handleGenerateSynthetic = async () => {
    setBusyId('synth');
    setError(null);
    setFeedback(null);
    try {
      await api.generateSynthetic(60);
      setFeedback('Generated a new explicitly labeled synthetic demonstration dataset and retrained all models.');
      await load();
      onDatasetChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Synthetic dataset generation failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleSelect = async (id: string) => {
    setBusyId(id);
    setError(null);
    try {
      await api.selectDataset(id);
      setFeedback('Dataset activated and all three ML models retrained.');
      await load();
      onDatasetChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to activate dataset.');
    } finally {
      setBusyId(null);
    }
  };

  const handlePreview = async (id: string) => {
    setError(null);
    try {
      const res = await api.previewDataset(id);
      if (!res?.dataset || !Array.isArray(res?.preview)) {
        throw new Error('Unexpected response format from dataset preview endpoint.');
      }
      setPreview(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to preview dataset.');
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deleteTarget) return;
    const id = deleteTarget.id;
    setDeleteTarget(null);
    setBusyId(id);
    setError(null);
    try {
      await api.deleteDataset(id);
      if (preview?.dataset.id === id) setPreview(null);
      setFeedback('Dataset removed from SQLite and disk.');
      await load();
      onDatasetChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete dataset.');
    } finally {
      setBusyId(null);
    }
  };

  if (loading && datasets.length === 0) return <LoadingState message="Loading dataset catalog..." />;

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} onRetry={load} />}
      {feedback && (
        <div className="rounded-lg bg-emerald-950/35 border border-emerald-500/35 px-4 py-2.5 text-xs text-emerald-200">
          {feedback}
        </div>
      )}

      {/* Upload Box */}
      <Panel
        title="Upload CSV or PCAP Network Dataset"
        subtitle="Supports CIC-IDS2017, ISCX VPN-nonVPN 2016 CSV exports, NETRA CSVs, libpcap (.pcap), and pcapng (.pcapng) captures (max 25 MB). No automatic downloads."
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => triggerDownload('/api/datasets/sample.csv', 'netra_sample_template.csv')}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-cyan-200 bg-[#152038] hover:bg-[#1C2B4A] border border-[#24344F] rounded-lg whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Sample CSV
            </button>
            <button
              onClick={handleGenerateSynthetic}
              disabled={busyId === 'synth'}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#152038] hover:bg-[#1C2B4A] border border-[#24344F] rounded-lg whitespace-nowrap cursor-pointer disabled:opacity-60"
            >
              <Plus className="w-3.5 h-3.5" />
              {busyId === 'synth' ? 'Generating...' : 'New Synthetic Demo'}
            </button>
          </div>
        }
      >
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          className={`border border-dashed rounded-xl bg-[#070D19] p-6 flex flex-col sm:flex-row items-center justify-between gap-4 transition-colors ${
            dragging ? 'border-cyan-400 bg-cyan-950/20' : 'border-[#2C4163]'
          }`}
        >
          <div className="text-center sm:text-left">
            <div className="text-sm font-medium text-slate-100">
              Drag & drop or select a local .csv, .pcap, or .pcapng file
            </div>
            <p className="text-xs text-slate-400 mt-1">
              NETRA validates file headers, counts valid vs invalid records/packets, imputes missing values, removes duplicates, extracts header metadata only (zero payload storage), and retrains all three ML models.
            </p>
          </div>
          <div className="shrink-0">
            <input
              ref={fileRef}
              type="file"
              accept=".csv,.pcap,.pcapng"
              onChange={handleUpload}
              className="hidden"
              id="netra-file-upload"
            />
            <label
              htmlFor="netra-file-upload"
              className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
                uploading ? 'opacity-60 pointer-events-none' : ''
              }`}
            >
              <Upload className="w-4 h-4" />
              {uploading ? 'Parsing & Training...' : 'Upload File'}
            </label>
          </div>
        </div>

        {uploadReport && (
          <div className="mt-4 pt-4 border-t border-[#1A2740] space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold text-slate-100">
                Upload Analysis Report: <span className="font-mono text-cyan-300">{uploadReport.name}</span>
              </div>
              <button
                type="button"
                onClick={() => setUploadReport(null)}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                Dismiss
              </button>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
              <div className="rounded-lg bg-[#070D19] border border-[#1E2D45] p-2.5">
                <div className="text-slate-400">Format & Size</div>
                <div className="font-mono text-slate-100 mt-0.5 uppercase">
                  {uploadReport.stats?.format || (uploadReport.source_type === 'pcap_upload' ? 'pcap' : 'csv')} · {formatBytes(uploadReport.stats?.file_size_bytes || 0)}
                </div>
              </div>
              <div className="rounded-lg bg-[#070D19] border border-[#1E2D45] p-2.5">
                <div className="text-slate-400">{uploadReport.source_type === 'pcap_upload' ? 'Packets Parsed' : 'Rows Scanned'}</div>
                <div className="font-mono text-slate-100 mt-0.5">{uploadReport.stats?.raw_rows ?? 0}</div>
              </div>
              <div className="rounded-lg bg-[#070D19] border border-[#1E2D45] p-2.5">
                <div className="text-slate-400">Valid Flows</div>
                <div className="font-mono text-emerald-400 mt-0.5">{uploadReport.stats?.cleaned_rows ?? 0}</div>
              </div>
              <div className="rounded-lg bg-[#070D19] border border-[#1E2D45] p-2.5">
                <div className="text-slate-400">{uploadReport.source_type === 'pcap_upload' ? 'Skipped / Invalid' : 'Invalid / Dupes'}</div>
                <div className="font-mono text-amber-300 mt-0.5">
                  {uploadReport.stats?.invalid_rows ?? 0} / {uploadReport.stats?.duplicate_rows_removed ?? 0}
                </div>
              </div>
              <div className="rounded-lg bg-[#070D19] border border-[#1E2D45] p-2.5">
                <div className="text-slate-400">Classifier Acc.</div>
                <div className="font-mono text-cyan-300 mt-0.5">
                  {uploadReport.training?.classification?.accuracy !== undefined
                    ? `${(uploadReport.training.classification.accuracy * 100).toFixed(1)}%`
                    : '—'}
                </div>
              </div>
              <div className="rounded-lg bg-[#070D19] border border-[#1E2D45] p-2.5">
                <div className="text-slate-400">Anomalies Flagged</div>
                <div className="font-mono text-amber-300 mt-0.5">
                  {uploadReport.training?.anomaly_detection?.flagged_count_total ?? 0}
                </div>
              </div>
            </div>
            {uploadReport.stats?.label_column && (
              <div className="rounded-lg bg-[#070D19] border border-[#1E2D45] p-2.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-300">
                <span>
                  Label column: <strong className="font-mono text-cyan-300">{uploadReport.stats.label_column}</strong>
                </span>
                <span>
                  Mapped categories: <strong className="font-mono text-emerald-400">{uploadReport.stats.mapped_category_count ?? 0}</strong>
                </span>
                <span>
                  Unmapped / non-category labels: <strong className="font-mono text-amber-300">{uploadReport.stats.unmapped_label_count ?? 0}</strong>
                </span>
                <span>
                  Security labels (BENIGN/Attack): <strong className="font-mono text-slate-100">{uploadReport.stats.security_label_count ?? 0}</strong>
                </span>
                {uploadReport.stats?.unmapped_labels && Object.keys(uploadReport.stats.unmapped_labels).length > 0 && (
                  <span className="w-full text-[11px] text-slate-400 font-mono mt-0.5">
                    Preserved as Unknown (not forced into Interactive):{' '}
                    {Object.entries(uploadReport.stats.unmapped_labels)
                      .map(([k, v]) => `${k} (${v})`)
                      .join(', ')}
                  </span>
                )}
              </div>
            )}
            {Array.isArray(uploadReport.stats?.invalid_examples) && uploadReport.stats.invalid_examples.length > 0 && (
              <div className="rounded-lg bg-amber-950/25 border border-amber-500/25 p-2.5 text-amber-200">
                <div className="font-medium mb-1">Sample Rejected Rows:</div>
                <ul className="list-disc list-inside space-y-0.5 font-mono text-[11px]">
                  {uploadReport.stats.invalid_examples.map((ex: string, i: number) => (
                    <li key={i}>{ex}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </Panel>

      {/* Dataset Catalog */}
      <Panel title="Managed Datasets" subtitle="Stored in SQLite metadata catalog with cleaning statistics">
        {datasets.length === 0 ? (
          <p className="text-sm text-slate-400 py-6 text-center">No datasets uploaded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2.5 pr-3 font-medium">Dataset Name</th>
                  <th className="py-2.5 pr-3 font-medium">Source</th>
                  <th className="py-2.5 pr-3 font-medium text-right">Cleaned Rows</th>
                  <th className="py-2.5 pr-3 font-medium text-right">Missing Imputed</th>
                  <th className="py-2.5 pr-3 font-medium text-right">Dupes Removed</th>
                  <th className="py-2.5 pr-3 font-medium">Status</th>
                  <th className="py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {datasets.map((ds) => (
                  <tr key={ds.id} className="hover:bg-[#111D33]/50">
                    <td className="py-2.5 pr-3">
                      <div className="font-medium text-slate-100">{ds.name}</div>
                      <div className="text-[11px] font-mono text-slate-500">{ds.id} · {typeof ds.created_at === 'string' ? ds.created_at.slice(0, 10) : '—'}</div>
                    </td>
                    <td className={`py-2.5 pr-3 whitespace-nowrap ${ds.is_synthetic ? 'text-amber-300' : 'text-cyan-300'}`}>
                      {ds.is_synthetic ? 'Synthetic Demo' : ds.source_type === 'pcap_upload' ? 'PCAP Upload' : 'CSV Upload'}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-right text-slate-200">{Number(ds.cleaned_row_count ?? 0).toLocaleString()}</td>
                    <td className="py-2.5 pr-3 font-mono text-right text-slate-400">{ds.missing_values ?? 0}</td>
                    <td className="py-2.5 pr-3 font-mono text-right text-slate-400">{ds.duplicate_rows ?? 0}</td>
                    <td className="py-2.5 pr-3 whitespace-nowrap text-slate-200">
                      {ds.is_active ? 'Active' : 'Stored'}
                    </td>
                    <td className="py-2.5 text-right whitespace-nowrap space-x-1.5">
                      <button
                        onClick={() => handlePreview(ds.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] text-slate-200 bg-[#152038] hover:bg-[#1C2B4A] rounded-md cursor-pointer"
                      >
                        <Eye className="w-3 h-3" /> Preview
                      </button>
                      {!ds.is_active && (
                        <button
                          onClick={() => handleSelect(ds.id)}
                          disabled={busyId === ds.id}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] text-cyan-200 bg-blue-600/25 hover:bg-blue-600/40 rounded-md cursor-pointer disabled:opacity-50"
                        >
                          <Check className="w-3 h-3" /> Use & Train
                        </button>
                      )}
                      {datasets.length > 1 && (
                        <button
                          onClick={() => setDeleteTarget(ds)}
                          disabled={busyId === ds.id}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] text-rose-300 bg-rose-950/40 hover:bg-rose-900/50 rounded-md cursor-pointer disabled:opacity-50"
                        >
                          <Trash2 className="w-3 h-3" /> Delete
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {/* Preview Panel */}
      {preview && (
        <Panel
          title={`Dataset Preview: ${preview.dataset.name}`}
          subtitle="First 15 cleaned flow records extracted for ML training"
          action={
            <button onClick={() => setPreview(null)} className="text-xs text-slate-400 hover:text-white cursor-pointer">
              Close Preview
            </button>
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2 pr-3 font-medium">Src → Dst</th>
                  <th className="py-2 pr-3 font-medium">Proto</th>
                  <th className="py-2 pr-3 font-medium text-right">Dur (s)</th>
                  <th className="py-2 pr-3 font-medium text-right">Fwd/Bwd</th>
                  <th className="py-2 pr-3 font-medium text-right">Bytes</th>
                  <th className="py-2 pr-3 font-medium text-right">PPS</th>
                  <th className="py-2 font-medium">Mapped Category</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {preview.preview.map((f) => (
                  <tr key={f.id}>
                    <td className="py-2 pr-3 font-mono text-slate-200 whitespace-nowrap">{f.src_ip} → {f.dst_ip}</td>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{f.protocol}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-300">{f.flow_duration.toFixed(2)}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-300">{f.fwd_packets}/{f.bwd_packets}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-300">{formatBytes(f.total_bytes)}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-300">{f.packets_per_sec.toFixed(1)}</td>
                    <td className="py-2 text-slate-200">{f.true_category}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {/* Supported Formats & Feature Mapping */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel
          title="Supported Dataset Formats"
          subtitle="Accepted local upload formats (header metadata only — no payload bodies stored)"
          className="lg:col-span-5"
        >
          <div className="divide-y divide-[#142036] text-xs">
            {[
              {
                name: 'CIC-IDS2017 CSV',
                detail: 'Flow export CSVs using standard headers like Flow Duration, Total Fwd Packets, Flow Bytes/s, Flow IAT Mean, and Label.',
              },
              {
                name: 'ISCX VPN-nonVPN 2016 CSV',
                detail: 'Maps VoIP, Chat, Browsing, Streaming, File Transfer, P2P, and Mail labels into NETRA traffic categories.',
              },
              {
                name: 'NETRA Standard CSV',
                detail: 'Direct canonical schema matching the downloadable Sample CSV template (minimum 25 valid flow rows).',
              },
              {
                name: 'libpcap (.pcap) & pcapng (.pcapng)',
                detail: 'Offline Ethernet/IPv4 packet captures parsed into bidirectional TCP/UDP/ICMP flow summaries in Python.',
              },
            ].map((item) => (
              <div key={item.name} className="py-2.5 first:pt-0 last:pb-0">
                <div className="font-semibold text-cyan-300">{item.name}</div>
                <p className="text-slate-400 mt-0.5 leading-relaxed">{item.detail}</p>
              </div>
            ))}
          </div>
        </Panel>

        <Panel
          title="Automatic Feature Mapping (CSV Aliases)"
          subtitle="How incoming column headers map to canonical NETRA ML features in backend/netra_engine.py"
          className="lg:col-span-7"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2 pr-3 font-medium">NETRA Feature</th>
                  <th className="py-2 font-medium">Accepted CSV Column Aliases</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {[
                  { target: 'src_ip / dst_ip', aliases: 'source ip, srcip, src addr · destination ip, dstip, dst addr' },
                  { target: 'src_port / dst_port', aliases: 'source port, srcport · destination port, dstport' },
                  { target: 'flow_duration', aliases: 'flow duration, duration' },
                  { target: 'fwd_packets / bwd_packets', aliases: 'total fwd packets, tot fwd pkts · total backward packets, tot bwd pkts' },
                  { target: 'bytes_in / bytes_out / total_bytes', aliases: 'total length of bwd packets, in_bytes · total length of fwd packets, out_bytes' },
                  { target: 'avg_packet_size', aliases: 'average packet size, pkt_len_mean, mean_pkt_len' },
                  { target: 'bytes_per_sec / packets_per_sec', aliases: 'flow bytes/s, throughput · flow packets/s, pps' },
                  { target: 'iat_mean', aliases: 'flow iat mean, mean_iat, inter_arrival_time' },
                  { target: 'label → category', aliases: 'label, traffic_category, category, class, true_category' },
                ].map((m) => (
                  <tr key={m.target}>
                    <td className="py-2 pr-3 font-mono text-cyan-300 whitespace-nowrap">{m.target}</td>
                    <td className="py-2 font-mono text-slate-400">{m.aliases}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      {/* Dataset Processing History */}
      <Panel
        title="Dataset Processing History"
        subtitle="Audit trail of dataset uploads, switches, generations, and deletions persisted in SQLite"
      >
        {processingHistory.length === 0 ? (
          <p className="text-xs text-slate-400 py-2">No dataset processing events recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2 pr-3 font-medium">Timestamp (UTC)</th>
                  <th className="py-2 pr-3 font-medium">Action</th>
                  <th className="py-2 font-medium">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {processingHistory.slice(0, 12).map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-2 pr-3 font-mono text-slate-400 whitespace-nowrap">{typeof ev.created_at === 'string' ? ev.created_at.slice(0, 19).replace('T', ' ') : '—'}</td>
                    <td className="py-2 pr-3 font-mono text-cyan-300 whitespace-nowrap">{typeof ev.event_type === 'string' ? ev.event_type.replace('_', ' ') : 'event'}</td>
                    <td className="py-2 text-slate-200">{ev.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title="Delete Dataset"
        message={`Are you sure you want to permanently remove "${deleteTarget?.name}" and its extracted flows from SQLite?`}
        confirmLabel="Delete Dataset"
        destructive
        onConfirm={handleDeleteConfirm}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}

import { X } from 'lucide-react';
import type { NetworkFlow } from '../types/netra';
import { formatBytes, riskTextColor } from './UiPrimitives';

export function FlowDetailModal({
  flow,
  onClose,
}: {
  flow: NetworkFlow | null;
  onClose: () => void;
}) {
  if (!flow) return null;
  let probs: Record<string, number> = flow.category_probs || flow.probabilities || {};
  if (Object.keys(probs).length === 0 && flow.category_probs_json) {
    try {
      probs = JSON.parse(flow.category_probs_json);
    } catch {
      probs = {};
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-end bg-black/65 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
    >
      <div className="h-full w-full max-w-lg bg-[#0A111F] border-l border-[#1E2D45] flex flex-col overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-[#1A2740]">
          <div className="min-w-0">
            <h3 className="text-base font-semibold text-white truncate">
              Flow Investigation
            </h3>
            <p className="text-xs font-mono text-slate-400 truncate mt-0.5">{flow.id}</p>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-[#152038] cursor-pointer"
            aria-label="Close flow detail"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          <div className="grid grid-cols-2 gap-4 text-sm border-b border-[#1A2740] pb-4">
            <div>
              <div className="text-[11px] text-slate-400">Source Endpoint</div>
              <div className="font-mono text-slate-100 mt-0.5">{flow.src_ip}:{flow.src_port}</div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Destination Endpoint</div>
              <div className="font-mono text-slate-100 mt-0.5">{flow.dst_ip}:{flow.dst_port}</div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Protocol</div>
              <div className="font-mono text-cyan-300 mt-0.5">{flow.protocol}</div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Timestamp</div>
              <div className="font-mono text-slate-300 text-xs mt-0.5">{flow.timestamp}</div>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 border-b border-[#1A2740] pb-4">
            <div>
              <div className="text-[11px] text-slate-400">Anomaly Score</div>
              <div className="text-lg font-mono font-semibold text-white mt-0.5">
                {flow.anomaly_score.toFixed(3)}
              </div>
              <div className="text-[11px] text-slate-500">
                {flow.is_anomaly ? 'Above threshold' : 'Normal range'}
              </div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Risk Heuristic</div>
              <div className={`text-lg font-mono font-semibold mt-0.5 ${riskTextColor(flow.risk_level)}`}>
                {flow.risk_score.toFixed(1)}
              </div>
              <div className="text-[11px] text-slate-500">{flow.risk_level}</div>
            </div>
            <div>
              <div className="text-[11px] text-slate-400">Attack Probability</div>
              <div className="text-lg font-mono font-semibold text-slate-200 mt-0.5">
                {flow.attack_probability !== null && flow.attack_probability !== undefined
                  ? `${(flow.attack_probability * 100).toFixed(1)}%`
                  : 'N/A'}
              </div>
              <div className="text-[11px] text-slate-500">
                {flow.attack_probability !== null ? 'Supervised label' : 'No verified label'}
              </div>
            </div>
          </div>

          <div className="border-b border-[#1A2740] pb-4">
            <div className="text-xs font-medium text-slate-300 mb-2.5">
              Random Forest Classification Probabilities
            </div>
            {Object.keys(probs).length > 0 ? (
              <div className="space-y-2.5">
                {Object.entries(probs).map(([label, prob]) => (
                  <div key={label}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="text-slate-300">{label}</span>
                      <span className="font-mono text-cyan-300">{(prob * 100).toFixed(1)}%</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-[#152038] overflow-hidden">
                      <div
                        className="h-full bg-gradient-to-r from-blue-600 to-cyan-400 rounded-full"
                        style={{ width: `${Math.max(2, prob * 100)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-400">
                Predicted category: <span className="text-slate-200">{flow.predicted_category || flow.true_category}</span>
              </p>
            )}
          </div>

          <div>
            <div className="text-xs font-medium text-slate-300 mb-2.5">Extracted Flow Features</div>
            <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Duration</dt>
                <dd className="font-mono text-slate-200">{flow.flow_duration.toFixed(3)} s</dd>
              </div>
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Total Packets</dt>
                <dd className="font-mono text-slate-200">{flow.packet_count}</dd>
              </div>
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Fwd / Bwd Pkts</dt>
                <dd className="font-mono text-slate-200">{flow.fwd_packets} / {flow.bwd_packets}</dd>
              </div>
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Total Bytes</dt>
                <dd className="font-mono text-slate-200">{formatBytes(flow.total_bytes)}</dd>
              </div>
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Avg Packet Size</dt>
                <dd className="font-mono text-slate-200">{flow.avg_packet_size.toFixed(1)} B</dd>
              </div>
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Bytes / sec</dt>
                <dd className="font-mono text-slate-200">{formatBytes(flow.bytes_per_sec)}/s</dd>
              </div>
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Packets / sec</dt>
                <dd className="font-mono text-slate-200">{flow.packets_per_sec.toFixed(1)}</dd>
              </div>
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Mean IAT</dt>
                <dd className="font-mono text-slate-200">{flow.iat_mean.toFixed(2)} ms</dd>
              </div>
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Detection Status</dt>
                <dd className="text-slate-200">{flow.detection_status}</dd>
              </div>
              <div className="flex justify-between border-b border-[#141F35] pb-1.5">
                <dt className="text-slate-400">Dataset Label</dt>
                <dd className="text-slate-200 truncate max-w-[140px]">{flow.known_label || 'Unlabeled'}</dd>
              </div>
            </dl>
          </div>

          <div className="rounded-lg bg-[#0D192E] border border-[#1E3254] p-3 text-xs text-slate-300 leading-relaxed">
            Statistical anomaly scores highlight unusual flow patterns relative to baseline traffic. An anomaly alone does not confirm a cyberattack without corroborating labels or analyst inspection.
          </div>
        </div>
      </div>
    </div>
  );
}

import { useEffect, useRef, useState } from 'react';
import { Info, Play, Square } from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { InterfaceInfo, MonitoringSession, NetworkFlow } from '../types/netra';
import { ErrorBanner, KpiMetric, LoadingState, Panel, formatBytes, formatTimeShort, riskTextColor } from '../components/UiPrimitives';

interface SamplePoint {
  time: string;
  bandwidth_kbps: number;
  packet_rate: number;
}

const tooltipStyle = {
  backgroundColor: '#0A111F',
  border: '1px solid #24344F',
  borderRadius: '8px',
  color: '#E2E8F0',
  fontSize: '12px',
};

export function MonitoringPage({ refreshTick }: { refreshTick: number }) {
  const [interfaces, setInterfaces] = useState<InterfaceInfo[]>([]);
  const [sessions, setSessions] = useState<MonitoringSession[]>([]);
  const [selectedIface, setSelectedIface] = useState('');
  const [mode, setMode] = useState<'offline_snapshot' | 'live_counters'>('offline_snapshot');
  const [durationLimit, setDurationLimit] = useState(300);
  const [activeSession, setActiveSession] = useState<MonitoringSession | null>(null);
  const [liveCounters, setLiveCounters] = useState<InterfaceInfo | null>(null);
  const [recentFlows, setRecentFlows] = useState<NetworkFlow[]>([]);
  const [samples, setSamples] = useState<SamplePoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);
  const stopTimerRef = useRef<number | null>(null);
  const initializedRef = useRef(false);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, settingsRes] = await Promise.all([
        api.interfaces(),
        api.getSettings().catch(() => null),
      ]);
      setInterfaces(res.interfaces);
      setSessions(res.sessions);

      if (!initializedRef.current) {
        const prefIface = settingsRes?.settings?.interface_name;
        const prefDur = settingsRes?.settings?.monitoring_duration_sec;
        if (prefDur) setDurationLimit(prefDur);
        if (prefIface && res.interfaces.some((i) => i.name === prefIface)) {
          setSelectedIface(prefIface);
        } else if (res.interfaces.length > 0) {
          setSelectedIface(res.interfaces[0].name);
        }
        initializedRef.current = true;
      } else if (res.interfaces.length > 0 && !res.interfaces.some((i) => i.name === selectedIface)) {
        setSelectedIface(res.interfaces[0].name);
      }

      if (res.interfaces.length > 0) {
        const match = res.interfaces.find((i) => i.name === (selectedIface || res.interfaces[0].name));
        setLiveCounters(match || res.interfaces[0]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to read network interfaces.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    return () => {
      if (timerRef.current) window.clearInterval(timerRef.current);
      if (stopTimerRef.current) window.clearTimeout(stopTimerRef.current);
    };
  }, [refreshTick]);

  const pollSession = async (sid: string) => {
    try {
      const res = await api.pollMonitor(sid);
      setActiveSession(res.session);
      setLiveCounters(res.interface_counters);
      setRecentFlows(res.recent_flows);
      const totalBytes = res.recent_flows.reduce((s, f) => s + f.total_bytes, 0);
      const totalPps = res.recent_flows.reduce((s, f) => s + f.packets_per_sec, 0);
      const label = formatTimeShort(new Date().toISOString());
      setSamples((prev) => [
        ...prev.slice(-19),
        {
          time: label,
          bandwidth_kbps: Number(((totalBytes * 8) / 1000 / Math.max(1, res.recent_flows.length)).toFixed(1)),
          packet_rate: Number(totalPps.toFixed(1)),
        },
      ]);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Polling failed.');
    }
  };

  const stopSessionById = async (sid: string) => {
    if (timerRef.current) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
    if (stopTimerRef.current) {
      window.clearTimeout(stopTimerRef.current);
      stopTimerRef.current = null;
    }
    try {
      const res = await api.stopMonitor(sid);
      setActiveSession(res.session);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not stop session.');
    }
  };

  const handleStart = async () => {
    setBusy(true);
    setError(null);
    setSamples([]);
    try {
      const limitSec = Math.max(10, Math.min(86400, Number(durationLimit) || 300));
      const res = await api.startMonitor({
        interface_name: selectedIface || interfaces[0]?.name || 'eth0',
        duration_limit_sec: limitSec,
        mode,
      });
      await pollSession(res.session_id);
      if (timerRef.current) window.clearInterval(timerRef.current);
      if (stopTimerRef.current) window.clearTimeout(stopTimerRef.current);
      timerRef.current = window.setInterval(() => {
        pollSession(res.session_id);
      }, 2500);
      stopTimerRef.current = window.setTimeout(() => {
        stopSessionById(res.session_id);
      }, limitSec * 1000);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not start monitoring session.');
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    if (!activeSession) return;
    setBusy(true);
    await stopSessionById(activeSession.id);
    setBusy(false);
  };

  if (loading && interfaces.length === 0) return <LoadingState message="Reading host network interfaces..." />;

  const isRunning = activeSession?.status === 'running';
  const currentIface = interfaces.find((i) => i.name === selectedIface) || liveCounters;

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} onRetry={load} />}

      <div className="rounded-xl bg-[#0D192E] border border-[#1E3254] px-4 py-3 flex items-start gap-3 text-xs text-slate-300 leading-relaxed">
        <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <strong className="text-slate-100">Capture Mode Transparency:</strong> This preview environment runs unprivileged without raw packet sockets or Npcap. NETRA reads real host interface counters from <span className="font-mono text-cyan-300">/proc/net/dev</span> and offers a safe <strong>Offline Replay Mode</strong> using stored flow metadata (zero packet payloads retained). For live Scapy packet capture locally, start <span className="font-mono text-cyan-300">backend/main.py</span> with administrator privileges (install Npcap on Windows).
        </div>
      </div>

      {/* Control Bar */}
      <Panel title="Session Controls" subtitle="Defaults synced from Settings · Select interface, collection mode, and duration limit">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
          <div>
            <label className="block text-xs text-slate-400 mb-1.5">Network Interface</label>
            <select
              value={selectedIface}
              onChange={(e) => setSelectedIface(e.target.value)}
              disabled={isRunning}
              className="w-full px-3 py-2 text-sm bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500 disabled:opacity-60"
            >
              {interfaces.map((iface) => (
                <option key={iface.name} value={iface.name}>
                  {iface.name} ({iface.source})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5">Collection Mode</label>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as 'offline_snapshot' | 'live_counters')}
              disabled={isRunning}
              className="w-full px-3 py-2 text-sm bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500 disabled:opacity-60"
            >
              <option value="offline_snapshot">Safe Offline Replay (Dataset Flows)</option>
              <option value="live_counters">Live OS Interface Counters (/proc/net/dev)</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5">Duration Limit (seconds)</label>
            <input
              type="number"
              min={10}
              max={86400}
              value={durationLimit}
              disabled={isRunning}
              onChange={(e) => setDurationLimit(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500 disabled:opacity-60"
            />
          </div>

          <div className="flex items-center gap-2.5">
            {!isRunning ? (
              <button
                onClick={handleStart}
                disabled={busy}
                className="flex-1 flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
              >
                <Play className="w-4 h-4" />
                Start Monitoring
              </button>
            ) : (
              <button
                onClick={handleStop}
                disabled={busy}
                className="flex-1 flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium text-white bg-rose-600 hover:bg-rose-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
              >
                <Square className="w-4 h-4" />
                Stop Monitoring
              </button>
            )}
          </div>
        </div>
      </Panel>

      {/* Session Metrics */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <KpiMetric
          label="Monitoring Status"
          value={isRunning ? 'Active' : activeSession ? 'Stopped' : 'Idle'}
          tone={isRunning ? 'cyan' : 'default'}
          subtext={mode === 'live_counters' ? 'OS counters' : 'Offline replay'}
        />
        <KpiMetric
          label="Session Packets"
          value={(activeSession?.packets_captured || 0).toLocaleString()}
          subtext="Header metadata only"
        />
        <KpiMetric
          label="Flows Generated"
          value={(activeSession?.flows_generated || 0).toLocaleString()}
          subtext="5-tuple aggregated"
        />
        <KpiMetric
          label="OS Interface RX"
          value={formatBytes(currentIface?.rx_bytes || 0)}
          tone="cyan"
          subtext={`${(currentIface?.rx_packets || 0).toLocaleString()} pkts`}
        />
        <KpiMetric
          label="OS Interface TX"
          value={formatBytes(currentIface?.tx_bytes || 0)}
          subtext={`${(currentIface?.tx_packets || 0).toLocaleString()} pkts`}
        />
      </div>

      {/* Live Bandwidth & Packet Rate Chart */}
      {samples.length > 0 && (
        <Panel
          title="Session Bandwidth & Packet Rate"
          subtitle="Real-time throughput across active polling intervals (last 20 samples)"
        >
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={samples} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="monBwGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22D3EE" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#22D3EE" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="time" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Area type="monotone" dataKey="bandwidth_kbps" name="Avg Bandwidth (kbps)" stroke="#22D3EE" strokeWidth={2} fill="url(#monBwGrad)" />
                <Area type="monotone" dataKey="packet_rate" name="Aggregate Rate (pkt/s)" stroke="#3B82F6" strokeWidth={2} fillOpacity={0} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      )}

      {/* Live / Offline Flow Table */}
      <Panel
        title={isRunning ? 'Active Flow Stream (Metadata Only)' : 'Latest Monitored Flow Snapshot'}
        subtitle={
          isRunning
            ? mode === 'live_counters'
              ? `Polling ${selectedIface} counters every 2.5 seconds alongside stored flow samples`
              : `Safe offline replay from active dataset (${selectedIface}) — not live wire capture`
            : 'Press Start Monitoring to begin collecting flow snapshots'
        }
      >
        {recentFlows.length === 0 ? (
          <p className="text-sm text-slate-400 py-6 text-center">
            No flow snapshots captured in this session yet. Click Start Monitoring above to begin.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2.5 pr-3 font-medium">Source IP:Port</th>
                  <th className="py-2.5 pr-3 font-medium">Destination IP:Port</th>
                  <th className="py-2.5 pr-3 font-medium">Protocol</th>
                  <th className="py-2.5 pr-3 font-medium text-right">Duration (s)</th>
                  <th className="py-2.5 pr-3 font-medium text-right">Packets</th>
                  <th className="py-2.5 pr-3 font-medium text-right">Rate (pkt/s)</th>
                  <th className="py-2.5 pr-3 font-medium">Category</th>
                  <th className="py-2.5 font-medium text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {recentFlows.map((f, idx) => (
                  <tr key={`${f.id}_${idx}`} className="hover:bg-[#111D33]/60">
                    <td className="py-2 pr-3 font-mono text-slate-200 whitespace-nowrap">{f.src_ip}:{f.src_port}</td>
                    <td className="py-2 pr-3 font-mono text-slate-300 whitespace-nowrap">{f.dst_ip}:{f.dst_port}</td>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{f.protocol}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-300">{f.flow_duration.toFixed(2)}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-200">{f.packet_count}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-300">{f.packets_per_sec.toFixed(1)}</td>
                    <td className="py-2 pr-3 text-slate-300 whitespace-nowrap">{f.predicted_category}</td>
                    <td className={`py-2 text-right whitespace-nowrap font-medium ${riskTextColor(f.risk_level)}`}>{f.risk_level}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {/* Recent Sessions History */}
      <Panel title="Recorded Monitoring Sessions" subtitle="Persisted in SQLite database">
        {sessions.length === 0 ? (
          <p className="text-xs text-slate-400">No monitoring sessions recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2 pr-3 font-medium">Session ID</th>
                  <th className="py-2 pr-3 font-medium">Interface</th>
                  <th className="py-2 pr-3 font-medium">Mode</th>
                  <th className="py-2 pr-3 font-medium">Status</th>
                  <th className="py-2 pr-3 font-medium text-right">Packets</th>
                  <th className="py-2 pr-3 font-medium text-right">Flows</th>
                  <th className="py-2 font-medium">Started</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {sessions.map((s) => (
                  <tr key={s.id}>
                    <td className="py-2 pr-3 font-mono text-slate-200">{s.id}</td>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{s.interface_name}</td>
                    <td className="py-2 pr-3 text-slate-300">{s.mode === 'live_counters' ? 'OS Counters' : 'Offline Replay'}</td>
                    <td className="py-2 pr-3 text-slate-200 capitalize">{s.status}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-200">{s.packets_captured.toLocaleString()}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-200">{s.flows_generated.toLocaleString()}</td>
                    <td className="py-2 font-mono text-slate-400">{s.started_at.slice(0, 19).replace('T', ' ')}</td>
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

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDownUp,
  ChevronDown,
  ChevronRight,
  Info,
  Network,
  Pause,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import {
  Area,
  AreaChart,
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
import { api, subscribeLiveStream } from '../services/api';
import { isNativeApp } from '../services/config';
import { useToast } from '../components/ToastProvider';
import type {
  InterfaceInfo,
  LiveFlow,
  LiveSnapshot,
  MonitoringSession,
} from '../types/netra';
import {
  ConfirmDialog,
  ErrorBanner,
  KpiMetric,
  LoadingState,
  Panel,
  formatBytes,
  formatTimeShort,
  riskTextColor,
} from '../components/UiPrimitives';

const PROTO_COLORS: Record<string, string> = {
  TCP: '#3B82F6',
  UDP: '#22D3EE',
  ICMP: '#F59E0B',
  Other: '#94A3B8',
};

const tooltipStyle = {
  backgroundColor: '#091120',
  border: '1px solid #223452',
  borderRadius: '8px',
  color: '#E2E8F0',
  fontSize: '12px',
};

export function MonitoringPage({
  refreshTick,
  onLiveStatusChange,
}: {
  refreshTick: number;
  onLiveStatusChange?: (status: string) => void;
}) {
  const { notify } = useToast();
  const [interfaces, setInterfaces] = useState<InterfaceInfo[]>([]);
  const [sessions, setSessions] = useState<MonitoringSession[]>([]);
  const [scapyAvailable, setScapyAvailable] = useState(false);
  const [selectedIface, setSelectedIface] = useState('');
  const [captureMode, setCaptureMode] = useState<'live_scapy' | 'live_counters'>('live_counters');
  const [durationLimit, setDurationLimit] = useState(300);

  const [snapshot, setSnapshot] = useState<LiveSnapshot | null>(null);
  const [displayPaused, setDisplayPaused] = useState(false);
  const pausedRef = useRef(false);
  const pendingSnapRef = useRef<LiveSnapshot | null>(null);
  const [sseState, setSseState] = useState<'connected' | 'reconnecting' | 'error'>('reconnecting');

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showClearConfirm, setShowClearConfirm] = useState(false);
  const [showWinGuide, setShowWinGuide] = useState(false);

  // Flow table filters & sorting
  const [flowSearch, setFlowSearch] = useState('');
  const [protoFilter, setProtoFilter] = useState('All');
  const [dirFilter, setDirFilter] = useState('All');
  const [sortKey, setSortKey] = useState<'last_seen' | 'packet_count' | 'total_bytes' | 'flow_duration'>('last_seen');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [selectedFlow, setSelectedFlow] = useState<LiveFlow | null>(null);
  const initializedRef = useRef(false);

  useEffect(() => {
    pausedRef.current = displayPaused;
  }, [displayPaused]);

  const loadInterfaces = async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, settingsRes] = await Promise.all([
        api.liveInterfaces(),
        api.getSettings().catch(() => null),
      ]);
      setInterfaces(res.interfaces || []);
      setSessions(res.sessions || []);
      setScapyAvailable(Boolean(res.scapy_available));
      if (!initializedRef.current) {
        if (res.scapy_available) setCaptureMode('live_scapy');
        const prefIface = settingsRes?.settings?.interface_name;
        const prefDur = settingsRes?.settings?.monitoring_duration_sec;
        if (prefDur) setDurationLimit(prefDur);
        if (prefIface && res.interfaces.some((i) => i.name === prefIface)) {
          setSelectedIface(prefIface);
        } else {
          const firstUp = res.interfaces.find((i) => i.status === 'up' && i.name !== 'lo');
          setSelectedIface(firstUp?.name || res.interfaces[0]?.name || '');
        }
        initializedRef.current = true;
      } else if (res.interfaces.length > 0 && !res.interfaces.some((i) => i.name === selectedIface)) {
        setSelectedIface(res.interfaces[0].name);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to enumerate network interfaces.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadInterfaces();
  }, [refreshTick]);

  // Subscribe to real Server-Sent Events stream
  useEffect(() => {
    const unsubscribe = subscribeLiveStream(
      (incoming) => {
        onLiveStatusChange?.(incoming.status);
        if (pausedRef.current) {
          pendingSnapRef.current = incoming;
          return;
        }
        setSnapshot(incoming);
        if (incoming.status === 'running' && incoming.interface_name && !initializedRef.current) {
          setSelectedIface(incoming.interface_name);
        }
      },
      (state) => setSseState(state),
    );
    return () => unsubscribe();
  }, [onLiveStatusChange]);

  const handleStart = async () => {
    if (!selectedIface) {
      setError('Select a network interface before starting capture.');
      return;
    }
    setBusy(true);
    setError(null);
    setDisplayPaused(false);
    pendingSnapRef.current = null;
    try {
      const limitSec = Math.max(10, Math.min(86400, Number(durationLimit) || 300));
      const snap = await api.startLive({
        interface_name: selectedIface,
        mode: captureMode,
        duration_limit_sec: limitSec,
      });
      setSnapshot(snap);
      onLiveStatusChange?.(snap.status);
      notify({
        kind: 'success',
        title: captureMode === 'live_scapy' ? 'Live packet capture started' : 'OS counter streaming started',
        description: `Monitoring ${selectedIface} (auto-stop after ${limitSec}s).`,
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Could not start live capture.';
      setError(msg);
      notify({ kind: 'error', title: 'Capture could not start', description: msg });
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    setError(null);
    try {
      const snap = await api.stopLive();
      setSnapshot(snap);
      onLiveStatusChange?.(snap.status);
      notify({
        kind: 'info',
        title: 'Monitoring stopped',
        description: 'Capture resources were released and session summary saved to SQLite.',
      });
      await loadInterfaces();
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Failed to stop monitoring session.';
      setError(msg);
      notify({ kind: 'error', title: 'Stop failed', description: msg });
    } finally {
      setBusy(false);
    }
  };

  const handleTogglePause = () => {
    setDisplayPaused((prev) => {
      const next = !prev;
      if (!next && pendingSnapRef.current) {
        setSnapshot(pendingSnapRef.current);
        pendingSnapRef.current = null;
      }
      notify({
        kind: 'info',
        title: next ? 'Display paused' : 'Display resumed',
        description: next
          ? 'Backend capture continues; charts and table are frozen for inspection.'
          : 'Synced UI with latest live snapshot.',
      });
      return next;
    });
  };

  const handleClearConfirm = async () => {
    setShowClearConfirm(false);
    setBusy(true);
    setError(null);
    try {
      const snap = await api.clearLive();
      setSnapshot(snap);
      setSelectedFlow(null);
      notify({
        kind: 'success',
        title: 'Live data cleared',
        description: 'Counters, active flow table, and chart history were reset.',
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to clear live data.');
    } finally {
      setBusy(false);
    }
  };

  const toggleSort = (key: typeof sortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir('desc');
    }
  };

  const chartData = useMemo(() => {
    return (snapshot?.history || []).map((pt) => ({
      ...pt,
      time: formatTimeShort(pt.timestamp),
      total_kb: Number((pt.total_bytes / 1024).toFixed(2)),
    }));
  }, [snapshot?.history]);

  const filteredFlows = useMemo(() => {
    const raw = snapshot?.flows || [];
    const q = flowSearch.trim().toLowerCase();
    const list = raw.filter((f) => {
      if (protoFilter !== 'All' && f.transport.toUpperCase() !== protoFilter && f.protocol.toUpperCase() !== protoFilter) {
        return false;
      }
      if (dirFilter !== 'All' && f.direction !== dirFilter) return false;
      if (q) {
        const hay = `${f.src_ip}:${f.src_port} ${f.dst_ip}:${f.dst_port} ${f.protocol} ${f.transport}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    return [...list].sort((a, b) => {
      const mul = sortDir === 'asc' ? 1 : -1;
      if (sortKey === 'last_seen') return a.last_seen.localeCompare(b.last_seen) * mul;
      return (Number(a[sortKey]) - Number(b[sortKey])) * mul;
    });
  }, [snapshot?.flows, flowSearch, protoFilter, dirFilter, sortKey, sortDir]);

  if (loading && interfaces.length === 0) {
    return <LoadingState message="Inspecting host network interfaces..." />;
  }

  const isRunning = snapshot?.status === 'running';
  const hasCaptureError = snapshot?.status === 'error' && Boolean(snapshot?.last_error);
  const st = snapshot?.stats;

  return (
    <div className="space-y-5">
      {/* Honest Live Status Header Strip */}
      <div
        className={`rounded-xl border px-4 py-3.5 flex flex-wrap items-center justify-between gap-4 ${
          isRunning
            ? 'bg-[#091C2B] border-cyan-500/35'
            : hasCaptureError
            ? 'bg-rose-950/30 border-rose-500/35'
            : 'bg-[#0B1221] border-[#1B2A42]'
        }`}
      >
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
          <span
            aria-hidden="true"
            className={`w-2 h-2 rounded-full shrink-0 ${
              isRunning ? 'bg-cyan-400 animate-pulse' : hasCaptureError ? 'bg-rose-400' : 'bg-slate-500'
            }`}
          />
          <span className={`text-sm font-semibold tracking-tight ${isRunning ? 'text-cyan-200' : hasCaptureError ? 'text-rose-200' : 'text-slate-200'}`}>
            {isRunning ? 'Live Monitoring Active' : hasCaptureError ? 'Capture Error' : 'Monitoring Stopped'}
          </span>
          <span aria-hidden="true" className="text-slate-700">·</span>
          <span className="text-xs text-slate-400 font-mono">
            {isRunning
              ? `${snapshot?.interface_name || selectedIface} (${snapshot?.mode === 'live_scapy' ? 'Scapy Raw Headers' : 'OS Interface Counters'})`
              : 'No active capture session'}
          </span>
          {displayPaused && (
            <>
              <span aria-hidden="true" className="text-slate-700">·</span>
              <span className="text-xs text-amber-300 font-medium">Display paused</span>
            </>
          )}
        </div>
        <div className="flex items-center gap-3 text-xs text-slate-400">
          <span className="whitespace-nowrap">
            Stream:{' '}
            <strong className={sseState === 'connected' ? 'text-emerald-400' : sseState === 'reconnecting' ? 'text-amber-300' : 'text-rose-400'}>
              {sseState === 'connected' ? 'Connected (SSE)' : sseState === 'reconnecting' ? 'Reconnecting' : 'Offline'}
            </strong>
          </span>
          <span aria-hidden="true" className="text-slate-700">·</span>
          <span className="whitespace-nowrap">
            Scapy: <strong className={scapyAvailable ? 'text-emerald-400' : 'text-slate-300'}>{scapyAvailable ? 'Available' : 'Not installed'}</strong>
          </span>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={loadInterfaces} />}
      {hasCaptureError && snapshot?.last_error && !error && (
        <ErrorBanner message={snapshot.last_error} />
      )}

      {isNativeApp() && (
        <div className="rounded-xl bg-[#0D1A2F] border border-cyan-500/30 px-4 py-3 flex items-start gap-3 text-xs text-slate-300 leading-relaxed">
          <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <div>
            <strong className="text-slate-100">Android Monitoring Scope:</strong> Desktop Scapy/Npcap capture does not run inside Android.
            This screen remotely displays live monitoring from your connected HTTPS FastAPI server. Capturing traffic directly on this phone requires a native Kotlin{' '}
            <span className="font-mono text-cyan-300">VpnService</span> implementation with explicit user consent (not bundled in this APK).
          </div>
        </div>
      )}

      {/* Transparency banner when Scapy is unavailable */}
      {!scapyAvailable && (
        <div className="rounded-xl bg-[#0C172B] border border-[#1E3150] px-4 py-3 flex items-start gap-3 text-xs text-slate-300 leading-relaxed">
          <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <div>
            <strong className="text-slate-100">Real OS Counters Active · Raw Packet Sniffing Unavailable Here:</strong>{' '}
            Scapy is not installed or raw socket access is disabled in this environment, so NETRA will never fake packet headers or protocol counts.
            You can stream real kernel RX/TX byte and packet deltas right now using <strong>OS Interface Counters</strong>, or run the FastAPI backend
            locally as Administrator with Npcap installed (Windows) for full Scapy packet header capture.
          </div>
        </div>
      )}

      {/* Network Interface Selection Cards */}
      <Panel
        title="Network Interface Selection"
        subtitle="Inspect available host adapters and select one before starting capture"
        action={
          <button
            type="button"
            onClick={loadInterfaces}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0F1B30] hover:bg-[#162642] border border-[#223452] rounded-lg transition-colors cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh Adapters
          </button>
        }
      >
        {interfaces.length === 0 ? (
          <p className="text-sm text-slate-400 py-4 text-center">No host network interfaces could be read.</p>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
            {interfaces.map((iface) => {
              const selected = iface.name === selectedIface;
              const isUp = iface.status === 'up';
              return (
                <button
                  key={iface.name}
                  type="button"
                  disabled={isRunning}
                  onClick={() => setSelectedIface(iface.name)}
                  className={`text-left rounded-xl p-4 border transition-all cursor-pointer disabled:cursor-not-allowed ${
                    selected
                      ? 'bg-[#0F1F38] border-cyan-500/60 shadow-[0_0_0_1px_rgba(34,211,238,0.2)]'
                      : 'bg-[#08101E] border-[#1A2840] hover:border-[#2B4166]'
                  } ${isRunning && !selected ? 'opacity-55' : ''}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <Network className={`w-4 h-4 shrink-0 ${selected ? 'text-cyan-400' : 'text-slate-500'}`} />
                      <span className="font-mono text-sm font-semibold text-white truncate">{iface.name}</span>
                    </div>
                    <span className={`text-[11px] font-medium whitespace-nowrap ${isUp ? 'text-emerald-400' : iface.status === 'down' ? 'text-slate-500' : 'text-amber-300'}`}>
                      {iface.status || 'unknown'}
                    </span>
                  </div>
                  <div className="mt-2.5 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px]">
                    <div className="text-slate-500 truncate">
                      IP: <span className="font-mono text-slate-200">{iface.ipv4 || '—'}</span>
                    </div>
                    <div className="text-slate-500 truncate">
                      MTU: <span className="font-mono text-slate-200">{iface.mtu ?? '—'}</span>
                    </div>
                    <div className="text-slate-500 truncate col-span-2">
                      MAC: <span className="font-mono text-slate-300">{iface.mac_address || '—'}</span>
                    </div>
                    <div className="text-slate-500 truncate">
                      RX: <span className="font-mono text-cyan-300">{formatBytes(iface.rx_bytes)}</span>
                    </div>
                    <div className="text-slate-500 truncate">
                      TX: <span className="font-mono text-slate-200">{formatBytes(iface.tx_bytes)}</span>
                    </div>
                  </div>
                  <div className="mt-2 pt-2 border-t border-[#16233A] flex items-center justify-between text-[11px] text-slate-500">
                    <span>{iface.source}</span>
                    <span className={iface.supports_raw_capture ? 'text-emerald-400' : 'text-slate-400'}>
                      {iface.supports_raw_capture ? 'Scapy ready' : 'Counters only'}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </Panel>

      {/* Capture Controls Bar */}
      <Panel
        title="Live Capture Controls"
        subtitle="Explicit user start required · Header metadata only (packet payloads are never retained)"
      >
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          <div className="md:col-span-4">
            <label htmlFor="live-mode-select" className="block text-xs text-slate-400 mb-1.5">
              Capture Engine Mode
            </label>
            <select
              id="live-mode-select"
              value={captureMode}
              onChange={(e) => setCaptureMode(e.target.value as 'live_scapy' | 'live_counters')}
              disabled={isRunning}
              className="w-full px-3 py-2 text-sm bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500 disabled:opacity-60"
            >
              <option value="live_scapy">
                Scapy Raw Packet Capture {!scapyAvailable ? '(Requires Npcap + Admin)' : '(Header-only)'}
              </option>
              <option value="live_counters">OS Interface Counters (Real RX/TX deltas)</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <label htmlFor="live-duration-input" className="block text-xs text-slate-400 mb-1.5">
              Duration Limit (s)
            </label>
            <input
              id="live-duration-input"
              type="number"
              min={10}
              max={86400}
              value={durationLimit}
              disabled={isRunning}
              onChange={(e) => setDurationLimit(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500 disabled:opacity-60"
            />
          </div>

          <div className="md:col-span-6 flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleStart}
              disabled={busy || isRunning || !selectedIface}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold uppercase tracking-wide text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <Play className="w-3.5 h-3.5" />
              Start Live Capture
            </button>
            <button
              type="button"
              onClick={handleStop}
              disabled={busy || !isRunning}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold uppercase tracking-wide text-white bg-rose-600 hover:bg-rose-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Square className="w-3.5 h-3.5" />
              Stop Live Capture
            </button>
            <button
              type="button"
              onClick={handleTogglePause}
              disabled={!snapshot}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0F1B30] hover:bg-[#162642] border border-[#243656] rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-40"
            >
              {displayPaused ? <Play className="w-3.5 h-3.5 text-amber-300" /> : <Pause className="w-3.5 h-3.5 text-cyan-400" />}
              {displayPaused ? 'Resume Display' : 'Pause Display'}
            </button>
            <button
              type="button"
              onClick={() => setShowClearConfirm(true)}
              disabled={busy}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-300 hover:text-rose-200 bg-[#0F1B30] hover:bg-rose-950/40 border border-[#243656] hover:border-rose-500/40 rounded-lg transition-colors whitespace-nowrap cursor-pointer disabled:opacity-40"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear Live Data
            </button>
          </div>
        </div>
      </Panel>

      {/* 11 Real-Time Traffic Metrics */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6 gap-3">
        <KpiMetric label="Total Packets" value={(st?.total_packets || 0).toLocaleString()} subtext={isRunning ? 'Live session' : 'Stopped'} />
        <KpiMetric label="Incoming Packets" value={(st?.incoming_packets || 0).toLocaleString()} tone="cyan" subtext="Inbound / RX" />
        <KpiMetric label="Outgoing Packets" value={(st?.outgoing_packets || 0).toLocaleString()} subtext="Outbound / TX" />
        <KpiMetric label="Download Bandwidth" value={`${(st?.download_kbps || 0).toFixed(1)} kbps`} tone="cyan" subtext="Current RX rate" />
        <KpiMetric label="Upload Bandwidth" value={`${(st?.upload_kbps || 0).toFixed(1)} kbps`} subtext="Current TX rate" />
        <KpiMetric label="Total Bytes" value={formatBytes(st?.total_bytes || 0)} tone="emerald" subtext="Cumulative session" />
        <KpiMetric label="Active Flows" value={(st?.active_flows || 0).toLocaleString()} subtext="5-tuple tracked" />
        <KpiMetric label="TCP Traffic" value={(st?.tcp_packets || 0).toLocaleString()} subtext="Packets" />
        <KpiMetric label="UDP Traffic" value={(st?.udp_packets || 0).toLocaleString()} subtext="Packets" />
        <KpiMetric label="ICMP Traffic" value={(st?.icmp_packets || 0).toLocaleString()} subtext="Packets" />
        <KpiMetric label="Other Protocols" value={(st?.other_packets || 0).toLocaleString()} subtext="Packets" />
        <KpiMetric label="Packet Rate" value={`${(st?.packet_rate_pps || 0).toFixed(1)} pkt/s`} subtext="Instantaneous" />
      </div>

      {/* Explicit Packet Direction Methodology */}
      {snapshot?.direction_method && (
        <p className="text-[11px] text-slate-400 px-1 leading-relaxed">
          <strong className="text-slate-300">Direction determination:</strong> {snapshot.direction_method}
        </p>
      )}

      {/* Real-Time Charts Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel
          title="Upload & Download Bandwidth"
          subtitle="Real-time throughput updated via Server-Sent Events (kbps, bounded last 120 samples)"
          className="lg:col-span-7"
        >
          <div className="h-[240px] w-full">
            {chartData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                Start live capture to stream upload and download bandwidth.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
                <AreaChart data={chartData} margin={{ top: 8, right: 12, left: -10, bottom: 0 }}>
                  <defs>
                    <linearGradient id="liveDlGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#22D3EE" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#22D3EE" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="liveUlGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#3B82F6" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                  <XAxis dataKey="time" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={22} />
                  <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Area type="monotone" dataKey="download_kbps" name="Download (kbps)" stroke="#22D3EE" strokeWidth={2} fill="url(#liveDlGrad)" isAnimationActive={false} />
                  <Area type="monotone" dataKey="upload_kbps" name="Upload (kbps)" stroke="#3B82F6" strokeWidth={2} fill="url(#liveUlGrad)" isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>

        <Panel
          title="Packet Rate"
          subtitle="Observed packets per second (pkt/s)"
          className="lg:col-span-5"
        >
          <div className="h-[240px] w-full">
            {chartData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No live packet-rate samples yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
                <LineChart data={chartData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                  <XAxis dataKey="time" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={22} />
                  <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Line type="monotone" dataKey="packet_rate_pps" name="Packets / sec" stroke="#10B981" strokeWidth={2} dot={false} isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>
      </div>

      {/* Real-Time Charts Row 2 */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <Panel title="Protocol Distribution" subtitle="Header-level TCP, UDP, ICMP & Other counts">
          <div className="h-[210px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
              <BarChart data={snapshot?.protocol_distribution || []} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="value" name="Packets" radius={[6, 6, 0, 0]} isAnimationActive={false}>
                  {(snapshot?.protocol_distribution || []).map((entry) => (
                    <Cell key={entry.name} fill={PROTO_COLORS[entry.name] || '#64748B'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Traffic Volume Distribution" subtitle="Cumulative session transfer (KB)">
          <div className="h-[210px] w-full">
            {chartData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                Waiting for session transfer data.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
                <AreaChart data={chartData} margin={{ top: 8, right: 10, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                  <XAxis dataKey="time" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={22} />
                  <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Area type="monotone" dataKey="total_kb" name="Total (KB)" stroke="#6366F1" strokeWidth={2} fill="#6366F1" fillOpacity={0.18} isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>

        <Panel title="Active Flow Count" subtitle="Concurrent 5-tuple entries in memory">
          <div className="h-[210px] w-full">
            {chartData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                Active flows populate during Scapy capture.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={0}>
                <LineChart data={chartData} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#18253D" vertical={false} />
                  <XAxis dataKey="time" tick={{ fill: '#94A3B8', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={22} />
                  <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Line type="monotone" dataKey="active_flows" name="Active Flows" stroke="#F59E0B" strokeWidth={2} dot={false} isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>
      </div>

      {/* Live 5-Tuple Flow Analysis Table */}
      <Panel
        title="Live Flow Analysis (5-Tuple Metadata)"
        subtitle="No packet payloads stored · ML predictions run ONLY when all 9 compatible flow features exist"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={flowSearch}
                onChange={(e) => setFlowSearch(e.target.value)}
                placeholder="Search IP, port, protocol..."
                className="pl-8 pr-3 py-1.5 text-xs bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 w-48"
              />
            </div>
            <select
              value={protoFilter}
              onChange={(e) => setProtoFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-[#060B14] border border-[#24344F] rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
              aria-label="Filter by protocol"
            >
              <option value="All">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
              <option value="TLS">TLS</option>
              <option value="DNS">DNS</option>
              <option value="HTTP">HTTP</option>
            </select>
            <select
              value={dirFilter}
              onChange={(e) => setDirFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-[#060B14] border border-[#24344F] rounded-lg text-slate-200 focus:outline-none focus:border-cyan-500"
              aria-label="Filter by direction"
            >
              <option value="All">All Directions</option>
              <option value="incoming">Incoming</option>
              <option value="outgoing">Outgoing</option>
              <option value="unknown">Unknown</option>
            </select>
          </div>
        }
      >
        {filteredFlows.length === 0 ? (
          <p className="text-xs text-slate-400 py-8 text-center">
            {snapshot?.mode === 'live_counters' && isRunning
              ? 'OS Interface Counters mode tracks kernel RX/TX totals without per-packet headers. Switch to Scapy Raw Packet Capture locally (with Npcap + Admin) to inspect individual 5-tuple flows.'
              : 'No live 5-tuple flows captured yet.'}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1E2D45] text-slate-400">
                  <th className="py-2.5 pr-3 font-medium">Source IP:Port</th>
                  <th className="py-2.5 pr-3 font-medium">Destination IP:Port</th>
                  <th className="py-2.5 pr-3 font-medium">Protocol</th>
                  <th className="py-2.5 pr-3 font-medium">Direction</th>
                  <th className="py-2.5 pr-3 font-medium text-right">
                    <button type="button" onClick={() => toggleSort('packet_count')} className="inline-flex items-center gap-1 hover:text-white cursor-pointer">
                      Packets <ArrowDownUp className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 pr-3 font-medium text-right">
                    <button type="button" onClick={() => toggleSort('total_bytes')} className="inline-flex items-center gap-1 hover:text-white cursor-pointer">
                      Bytes <ArrowDownUp className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 pr-3 font-medium text-right">
                    <button type="button" onClick={() => toggleSort('last_seen')} className="inline-flex items-center gap-1 hover:text-white cursor-pointer">
                      Last Seen <ArrowDownUp className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 font-medium text-right">ML Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#142036]">
                {filteredFlows.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => setSelectedFlow(f)}
                    className="hover:bg-[#111D33]/75 cursor-pointer transition-colors"
                  >
                    <td className="py-2 pr-3 font-mono text-slate-200 whitespace-nowrap">{f.src_ip}:{f.src_port}</td>
                    <td className="py-2 pr-3 font-mono text-slate-300 whitespace-nowrap">{f.dst_ip}:{f.dst_port}</td>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{f.protocol}</td>
                    <td className="py-2 pr-3 capitalize text-slate-300">{f.direction}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-200 tabular-nums">{f.packet_count}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-200 tabular-nums">{formatBytes(f.total_bytes)}</td>
                    <td className="py-2 pr-3 font-mono text-right text-slate-400 whitespace-nowrap">{formatTimeShort(f.last_seen)}</td>
                    <td className={`py-2 text-right whitespace-nowrap font-medium ${f.ml_status === 'scored' ? riskTextColor(f.risk_level || 'Low Risk') : 'text-slate-400'}`}>
                      {f.ml_status === 'scored' ? f.predicted_category || 'Scored' : 'Incomplete features'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {/* Bottom Row: Live Events & Session History */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel title="Recent Capture Events" subtitle="Bounded operational log for this live monitor" className="lg:col-span-5">
          {!snapshot?.events || snapshot.events.length === 0 ? (
            <p className="text-xs text-slate-500 py-3">No live events recorded yet.</p>
          ) : (
            <div className="divide-y divide-[#142036] max-h-[240px] overflow-y-auto text-xs">
              {snapshot.events.map((ev) => (
                <div key={ev.id} className="py-2 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <span className={ev.level === 'error' ? 'text-rose-400' : ev.level === 'warning' ? 'text-amber-300' : 'text-cyan-300'}>
                      {ev.level.toUpperCase()}
                    </span>
                    <p className="text-slate-300 mt-0.5 leading-relaxed break-words">{ev.message}</p>
                  </div>
                  <span className="font-mono text-slate-500 whitespace-nowrap shrink-0">{formatTimeShort(ev.timestamp)}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel title="Recorded Monitoring Sessions" subtitle="Persisted session summaries in SQLite" className="lg:col-span-7">
          {sessions.length === 0 ? (
            <p className="text-xs text-slate-500 py-3">No monitoring sessions recorded yet.</p>
          ) : (
            <div className="overflow-x-auto max-h-[240px]">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#1E2D45] text-slate-400">
                    <th className="py-2 pr-3 font-medium">Session ID</th>
                    <th className="py-2 pr-3 font-medium">Interface</th>
                    <th className="py-2 pr-3 font-medium">Mode</th>
                    <th className="py-2 pr-3 font-medium">Status</th>
                    <th className="py-2 pr-3 font-medium text-right">Packets</th>
                    <th className="py-2 font-medium">Started</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#142036]">
                  {sessions.map((s) => (
                    <tr key={s.id}>
                      <td className="py-2 pr-3 font-mono text-slate-200">{s.id}</td>
                      <td className="py-2 pr-3 font-mono text-cyan-300">{s.interface_name}</td>
                      <td className="py-2 pr-3 text-slate-300 whitespace-nowrap">
                        {s.mode === 'live_scapy' ? 'Scapy Raw' : s.mode === 'live_counters' ? 'OS Counters' : 'Offline Replay'}
                      </td>
                      <td className="py-2 pr-3 capitalize text-slate-200">{s.status}</td>
                      <td className="py-2 pr-3 font-mono text-right text-slate-200 tabular-nums">{s.packets_captured.toLocaleString()}</td>
                      <td className="py-2 font-mono text-slate-400 whitespace-nowrap">{s.started_at.slice(0, 19).replace('T', ' ')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </div>

      {/* Collapsible Windows Npcap / Admin Setup Panel */}
      <section className="rounded-xl bg-[#0B1221] border border-[#1B2A42] overflow-hidden">
        <button
          type="button"
          onClick={() => setShowWinGuide((v) => !v)}
          className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left cursor-pointer hover:bg-[#0E182B] transition-colors"
          aria-expanded={showWinGuide}
        >
          <div className="flex items-center gap-2.5 text-sm font-semibold text-slate-200">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            Windows Live Capture Setup (Npcap, Administrator & Troubleshooting)
          </div>
          {showWinGuide ? <ChevronDown className="w-4 h-4 text-slate-400" /> : <ChevronRight className="w-4 h-4 text-slate-400" />}
        </button>
        {showWinGuide && (
          <div className="px-5 pb-5 pt-2 border-t border-[#17243B] text-xs text-slate-300 space-y-3 leading-relaxed">
            <ol className="list-decimal list-inside space-y-1.5">
              <li>Install <strong>Npcap</strong> from <span className="font-mono text-cyan-300">https://npcap.com/</span> and enable <strong>"Install Npcap in WinPcap API-compatible Mode"</strong>.</li>
              <li>Open PowerShell <strong>as Administrator</strong>, activate <span className="font-mono text-cyan-300">backend\.venv</span>, and run <span className="font-mono text-cyan-300">pip install -r requirements.txt</span> (includes <span className="font-mono">scapy</span> and <span className="font-mono">psutil</span>).</li>
              <li>Start FastAPI: <span className="font-mono text-cyan-300">uvicorn main:app --host 127.0.0.1 --port 8000</span>.</li>
              <li>In a second terminal, point the frontend to FastAPI: <span className="font-mono text-cyan-300">$env:NETRA_API_URL="http://127.0.0.1:8000"; npm run dev</span>.</li>
              <li>Select your active Wi-Fi or Ethernet adapter above, choose <strong>Scapy Raw Packet Capture</strong>, and click <strong>Start Live Capture</strong>.</li>
            </ol>
            <p className="text-slate-400">
              Troubleshooting: If permission is denied, confirm PowerShell is elevated and no VPN/security tool is locking the adapter. Only capture traffic on networks you own or have explicit permission to monitor.
            </p>
          </div>
        )}
      </section>

      {/* Flow Detail Drawer / Modal */}
      {selectedFlow && (
        <div
          className="fixed inset-0 z-[65] flex justify-end bg-black/65 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          onClick={() => setSelectedFlow(null)}
        >
          <div
            className="w-full max-w-md h-full bg-[#0A1221] border-l border-[#1E2F4B] p-6 overflow-y-auto space-y-5 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-white">Live Flow Inspector</h3>
                <p className="text-xs font-mono text-cyan-300 mt-1 break-all">{selectedFlow.id}</p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedFlow(null)}
                className="p-1.5 text-slate-400 hover:text-white rounded-lg cursor-pointer"
                aria-label="Close flow details"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg bg-[#060C18] border border-[#192842] p-3">
                <div className="text-slate-500">Direction</div>
                <div className="font-medium text-slate-100 capitalize mt-1">{selectedFlow.direction}</div>
              </div>
              <div className="rounded-lg bg-[#060C18] border border-[#192842] p-3">
                <div className="text-slate-500">Protocol</div>
                <div className="font-mono text-cyan-300 mt-1">{selectedFlow.protocol} ({selectedFlow.transport})</div>
              </div>
              <div className="rounded-lg bg-[#060C18] border border-[#192842] p-3">
                <div className="text-slate-500">Packets (Fwd / Bwd)</div>
                <div className="font-mono text-slate-100 mt-1">{selectedFlow.packet_count} ({selectedFlow.fwd_packets} / {selectedFlow.bwd_packets})</div>
              </div>
              <div className="rounded-lg bg-[#060C18] border border-[#192842] p-3">
                <div className="text-slate-500">Total Bytes</div>
                <div className="font-mono text-slate-100 mt-1">{formatBytes(selectedFlow.total_bytes)}</div>
              </div>
              <div className="rounded-lg bg-[#060C18] border border-[#192842] p-3">
                <div className="text-slate-500">Duration</div>
                <div className="font-mono text-slate-100 mt-1">{selectedFlow.flow_duration.toFixed(4)} s</div>
              </div>
              <div className="rounded-lg bg-[#060C18] border border-[#192842] p-3">
                <div className="text-slate-500">Mean IAT</div>
                <div className="font-mono text-slate-100 mt-1">{selectedFlow.iat_mean.toFixed(2)} ms</div>
              </div>
            </div>

            <div className="rounded-xl bg-[#070E1C] border border-[#1C2C47] p-4 space-y-2.5 text-xs">
              <div className="font-semibold text-slate-100">ML Model Integration</div>
              <p className="text-slate-400 leading-relaxed">{selectedFlow.ml_note}</p>
              {selectedFlow.missing_features.length > 0 && (
                <div>
                  <div className="text-amber-300 font-medium">Missing features:</div>
                  <div className="font-mono text-amber-200/90 mt-1">{selectedFlow.missing_features.join(', ')}</div>
                </div>
              )}
              {selectedFlow.ml_status === 'scored' && (
                <div className="space-y-1.5 pt-1 border-t border-[#17253D]">
                  <div className="flex justify-between">
                    <span className="text-slate-400">Predicted Category</span>
                    <span className="font-medium text-cyan-300">{selectedFlow.predicted_category || '—'}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Anomaly Score</span>
                    <span className="font-mono text-slate-100">{selectedFlow.anomaly_score ?? '—'}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Risk Indicator</span>
                    <span className={`font-medium ${riskTextColor(selectedFlow.risk_level || 'Low Risk')}`}>
                      {selectedFlow.risk_level || '—'}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 pt-1">
                    An elevated anomaly score reflects statistical deviation from baseline traffic only, not a confirmed cyberattack.
                  </p>
                </div>
              )}
            </div>

            <div className="text-[11px] text-slate-500 space-y-1 font-mono">
              <div>First seen: {selectedFlow.first_seen}</div>
              <div>Last seen: {selectedFlow.last_seen}</div>
              <div>Payload bytes stored: 0 (header-only capture)</div>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={showClearConfirm}
        title="Clear Live Capture Data?"
        description="This resets the live packet counters, chart history, and in-memory 5-tuple flow table. Recorded session summaries in SQLite remain intact."
        confirmLabel="Clear Live Data"
        destructive
        onConfirm={handleClearConfirm}
        onCancel={() => setShowClearConfirm(false)}
      />
    </div>
  );
}

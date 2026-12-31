import { useEffect, useState } from 'react';
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Download, Search } from 'lucide-react';
import { api, triggerDownload } from '../services/api';
import type { NetworkFlow } from '../types/netra';
import { FlowDetailModal } from '../components/FlowDetailModal';
import { ErrorBanner, LoadingState, Panel, formatBytes, riskTextColor } from '../components/UiPrimitives';

export function FlowsPage({ refreshTick }: { refreshTick: number }) {
  const [items, setItems] = useState<NetworkFlow[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 15;
  const [search, setSearch] = useState('');
  const [riskLevel, setRiskLevel] = useState('All');
  const [category, setCategory] = useState('All');
  const [protocol, setProtocol] = useState('All');
  const [status, setStatus] = useState('All');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [sortBy, setSortBy] = useState('risk_score');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<NetworkFlow | null>(null);

  const load = async (targetPage = page) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.flows({
        search,
        risk_level: riskLevel,
        category,
        protocol,
        status,
        date_from: dateFrom,
        date_to: dateTo,
        sort_by: sortBy,
        sort_dir: sortDir,
        page: targetPage,
        page_size: pageSize,
      });
      if (!Array.isArray(res?.items)) {
        throw new Error('Unexpected response format from /api/flows (missing items list).');
      }
      setItems(res.items);
      setTotal(Number(res.total ?? res.items.length));
      setPage(Number(res.page ?? targetPage));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load network flows.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const t = window.setTimeout(() => load(1), 150);
    return () => window.clearTimeout(t);
  }, [search, riskLevel, category, protocol, status, dateFrom, dateTo, sortBy, sortDir, refreshTick]);

  const toggleSort = (col: string) => {
    if (sortBy === col) {
      setSortDir(sortDir === 'desc' ? 'asc' : 'desc');
    } else {
      setSortBy(col);
      setSortDir('desc');
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const SortIcon = ({ col }: { col: string }) =>
    sortBy === col ? (sortDir === 'desc' ? <ArrowDown className="w-3 h-3 inline ml-1 text-cyan-400" /> : <ArrowUp className="w-3 h-3 inline ml-1 text-cyan-400" />) : null;

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} onRetry={() => load(page)} />}

      <Panel
        title="Suspicious Network Flows Investigation"
        subtitle={`${total.toLocaleString()} matching flows · Click any row to inspect features and probabilities`}
        action={
          <button
            onClick={() => {
              const qs = new URLSearchParams();
              if (search) qs.set('search', search);
              if (riskLevel !== 'All') qs.set('risk_level', riskLevel);
              if (category !== 'All') qs.set('category', category);
              if (protocol !== 'All') qs.set('protocol', protocol);
              if (status !== 'All') qs.set('status', status);
              const q = qs.toString();
              triggerDownload(`/api/export/flows.csv${q ? `?${q}` : ''}`, 'netra_flows_export.csv');
            }}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#152038] hover:bg-[#1C2B4A] border border-[#24344F] rounded-lg cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export Filtered CSV
          </button>
        }
      >
        {/* Filter Bar */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 mb-4">
          <div className="relative lg:col-span-2">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search IP, flow ID, protocol..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full pl-8 pr-3 py-2 text-xs bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <select value={riskLevel} onChange={(e) => setRiskLevel(e.target.value)} className="px-2.5 py-2 text-xs bg-[#060B14] border border-[#24344F] rounded-lg text-slate-200">
            <option value="All">All Risk Levels</option>
            <option value="High Risk">High Risk</option>
            <option value="Medium Risk">Medium Risk</option>
            <option value="Low Risk">Low Risk</option>
          </select>
          <select value={category} onChange={(e) => setCategory(e.target.value)} className="px-2.5 py-2 text-xs bg-[#060B14] border border-[#24344F] rounded-lg text-slate-200">
            <option value="All">All Categories</option>
            <option value="Interactive Traffic">Interactive</option>
            <option value="Streaming Traffic">Streaming</option>
            <option value="File Transfer Traffic">File Transfer</option>
          </select>
          <select value={protocol} onChange={(e) => setProtocol(e.target.value)} className="px-2.5 py-2 text-xs bg-[#060B14] border border-[#24344F] rounded-lg text-slate-200">
            <option value="All">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="TLS">TLS</option>
            <option value="QUIC">QUIC</option>
            <option value="DNS">DNS</option>
            <option value="SSH">SSH</option>
            <option value="FTP">FTP</option>
            <option value="ICMP">ICMP</option>
          </select>
          <select value={status} onChange={(e) => setStatus(e.target.value)} className="px-2.5 py-2 text-xs bg-[#060B14] border border-[#24344F] rounded-lg text-slate-200">
            <option value="All">All Statuses</option>
            <option value="Flagged Anomaly">Flagged Anomaly</option>
            <option value="Under Review">Under Review</option>
            <option value="Normal">Normal</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-3 mb-4 text-xs text-slate-400">
          <label className="flex items-center gap-2">
            <span>From</span>
            <input type="date" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} className="px-2 py-1 bg-[#060B14] border border-[#24344F] rounded-md text-slate-200" />
          </label>
          <label className="flex items-center gap-2">
            <span>To</span>
            <input type="date" value={dateTo} onChange={(e) => setDateTo(e.target.value)} className="px-2 py-1 bg-[#060B14] border border-[#24344F] rounded-md text-slate-200" />
          </label>
          {(search || riskLevel !== 'All' || category !== 'All' || protocol !== 'All' || status !== 'All' || dateFrom || dateTo) && (
            <button
              onClick={() => {
                setSearch('');
                setRiskLevel('All');
                setCategory('All');
                setProtocol('All');
                setStatus('All');
                setDateFrom('');
                setDateTo('');
              }}
              className="text-cyan-400 hover:underline cursor-pointer"
            >
              Reset filters
            </button>
          )}
        </div>

        {loading ? (
          <LoadingState message="Filtering flows..." />
        ) : items.length === 0 ? (
          <p className="text-sm text-slate-400 py-8 text-center">No flows match the selected filter criteria.</p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#1E2D45] text-slate-400">
                    <th className="py-2.5 pr-3 font-medium cursor-pointer whitespace-nowrap" onClick={() => toggleSort('id')}>Flow ID<SortIcon col="id" /></th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Source IP</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Dest IP</th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Ports</th>
                    <th className="py-2.5 pr-3 font-medium">Proto</th>
                    <th className="py-2.5 pr-3 font-medium text-right cursor-pointer whitespace-nowrap" onClick={() => toggleSort('flow_duration')}>Dur (s)<SortIcon col="flow_duration" /></th>
                    <th className="py-2.5 pr-3 font-medium text-right cursor-pointer whitespace-nowrap" onClick={() => toggleSort('packet_count')}>Pkts<SortIcon col="packet_count" /></th>
                    <th className="py-2.5 pr-3 font-medium text-right cursor-pointer whitespace-nowrap" onClick={() => toggleSort('total_bytes')}>Bytes<SortIcon col="total_bytes" /></th>
                    <th className="py-2.5 pr-3 font-medium whitespace-nowrap">Category</th>
                    <th className="py-2.5 pr-3 font-medium text-right cursor-pointer whitespace-nowrap" onClick={() => toggleSort('anomaly_score')}>Anomaly<SortIcon col="anomaly_score" /></th>
                    <th className="py-2.5 pr-3 font-medium text-right cursor-pointer whitespace-nowrap" onClick={() => toggleSort('risk_score')}>Risk<SortIcon col="risk_score" /></th>
                    <th className="py-2.5 font-medium whitespace-nowrap">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#142036]">
                  {items.map((f) => (
                    <tr key={f.id} onClick={() => setSelectedFlow(f)} className="hover:bg-[#111D33]/80 cursor-pointer">
                      <td className="py-2 pr-3 font-mono text-slate-300 whitespace-nowrap">{f.id.split('_').pop()}</td>
                      <td className="py-2 pr-3 font-mono text-slate-200 whitespace-nowrap">{f.src_ip}</td>
                      <td className="py-2 pr-3 font-mono text-slate-200 whitespace-nowrap">{f.dst_ip}</td>
                      <td className="py-2 pr-3 font-mono text-slate-400 whitespace-nowrap">{f.src_port}→{f.dst_port}</td>
                      <td className="py-2 pr-3 font-mono text-cyan-300">{f.protocol}</td>
                      <td className="py-2 pr-3 font-mono text-right text-slate-300">{f.flow_duration.toFixed(2)}</td>
                      <td className="py-2 pr-3 font-mono text-right text-slate-200">{f.packet_count}</td>
                      <td className="py-2 pr-3 font-mono text-right text-slate-300 whitespace-nowrap">{formatBytes(f.total_bytes)}</td>
                      <td className="py-2 pr-3 text-slate-300 whitespace-nowrap">{(f.predicted_category || '').replace(' Traffic', '')}</td>
                      <td className="py-2 pr-3 font-mono text-right text-slate-200">{f.anomaly_score.toFixed(3)}</td>
                      <td className={`py-2 pr-3 font-medium text-right whitespace-nowrap ${riskTextColor(f.risk_level)}`}>{f.risk_score.toFixed(1)} · {f.risk_level.replace(' Risk', '')}</td>
                      <td className="py-2 text-slate-300 whitespace-nowrap">{f.detection_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="mt-4 pt-3 border-t border-[#1A2740] flex items-center justify-between text-xs text-slate-400">
              <span>
                Page <span className="font-mono text-slate-200">{page}</span> of <span className="font-mono text-slate-200">{totalPages}</span> ({total.toLocaleString()} total flows)
              </span>
              <div className="flex items-center gap-2">
                <button
                  disabled={page <= 1}
                  onClick={() => load(page - 1)}
                  className="p-1.5 rounded-lg bg-[#152038] hover:bg-[#1C2B4A] text-slate-200 disabled:opacity-40 cursor-pointer"
                  aria-label="Previous page"
                >
                  <ChevronLeft className="w-4 h-4" />
                </button>
                <button
                  disabled={page >= totalPages}
                  onClick={() => load(page + 1)}
                  className="p-1.5 rounded-lg bg-[#152038] hover:bg-[#1C2B4A] text-slate-200 disabled:opacity-40 cursor-pointer"
                  aria-label="Next page"
                >
                  <ChevronRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          </>
        )}
      </Panel>

      <FlowDetailModal flow={selectedFlow} onClose={() => setSelectedFlow(null)} />
    </div>
  );
}

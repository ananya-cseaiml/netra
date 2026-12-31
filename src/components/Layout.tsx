import React, { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  ChevronDown,
  ChevronRight,
  Cpu,
  Database,
  Download,
  FileBarChart2,
  Gauge,
  LayoutDashboard,
  Menu,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Radio,
  RefreshCw,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  WifiOff,
  X,
} from 'lucide-react';
import type { HealthResponse, ModuleId } from '../types/netra';
import { NetraLogo } from './NetraLogo';
import { triggerDownload } from '../services/api';

interface NavItem {
  id: ModuleId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  group: string;
}

export const NAV_GROUPS = ['Monitor', 'Analyze', 'Investigate', 'Manage', 'Laboratory & Data', 'Reporting & System'] as const;

export const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, group: 'Monitor' },
  { id: 'monitoring', label: 'Live Network Monitor', icon: Radio, group: 'Monitor' },
  { id: 'classification', label: 'Traffic Classification', icon: Network, group: 'Analyze' },
  { id: 'anomalies', label: 'Anomaly Detection', icon: AlertTriangle, group: 'Analyze' },
  { id: 'congestion', label: 'Congestion Prediction', icon: Gauge, group: 'Analyze' },
  { id: 'risk', label: 'Risk Analysis', icon: ShieldAlert, group: 'Investigate' },
  { id: 'flows', label: 'Suspicious Flows', icon: Activity, group: 'Investigate' },
  { id: 'management', label: 'Intelligent Management', icon: SlidersHorizontal, group: 'Manage' },
  { id: 'evaluation', label: 'ML Model Laboratory', icon: BarChart3, group: 'Laboratory & Data' },
  { id: 'datasets', label: 'Dataset Center', icon: Database, group: 'Laboratory & Data' },
  { id: 'reports', label: 'Reports and Analytics', icon: FileBarChart2, group: 'Reporting & System' },
  { id: 'settings', label: 'Settings', icon: Settings, group: 'Reporting & System' },
];

export function Layout({
  activeModule,
  onSelectModule,
  health,
  liveStatus = 'stopped',
  isOnline = true,
  onRefresh,
  refreshing,
  children,
}: {
  activeModule: ModuleId;
  onSelectModule: (id: ModuleId) => void;
  health: HealthResponse | null;
  liveStatus?: string;
  isOnline?: boolean;
  onRefresh: () => void;
  refreshing: boolean;
  children: React.ReactNode;
}) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(NAV_GROUPS.map((g) => [g, true])),
  );

  const current = NAV_ITEMS.find((n) => n.id === activeModule) || NAV_ITEMS[0];
  const isSynth = Boolean(health?.active_dataset?.is_synthetic);
  const isLiveRunning = liveStatus === 'running';
  const backendOnline = Boolean(health && health.status !== 'degraded' && health.engine !== 'node-only');

  const toggleGroup = (grp: string) => {
    setExpandedGroups((prev) => ({ ...prev, [grp]: !prev[grp] }));
  };

  const renderSidebar = (isMobile: boolean) => {
    const iconOnly = collapsed && !isMobile;
    return (
      <div className="flex flex-col h-full bg-[#080E1B] border-r border-[#18253D]">
        <div className={`flex items-center ${iconOnly ? 'justify-center px-2' : 'justify-between px-4'} py-4 border-b border-[#162238]`}>
          <a
            href="#/overview"
            onClick={(e) => {
              e.preventDefault();
              onSelectModule('overview');
              setMobileOpen(false);
            }}
            className="flex items-center gap-3 min-w-0 cursor-pointer"
            title="NETRA Overview"
          >
            <NetraLogo size={32} />
            {!iconOnly && (
              <div className="min-w-0">
                <div className="text-[16px] font-bold tracking-tight text-white font-display leading-none">
                  NETRA
                </div>
                <div className="text-[11px] text-cyan-400/90 mt-1 truncate">
                  Monitor · Understand · Predict
                </div>
              </div>
            )}
          </a>
          {isMobile ? (
            <button
              onClick={() => setMobileOpen(false)}
              className="p-1.5 text-slate-400 hover:text-white rounded-md cursor-pointer"
              aria-label="Close navigation menu"
            >
              <X className="w-5 h-5" />
            </button>
          ) : !iconOnly ? (
            <button
              onClick={() => setCollapsed(true)}
              className="p-1.5 text-slate-500 hover:text-slate-200 rounded-md cursor-pointer"
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
            >
              <PanelLeftClose className="w-4 h-4" />
            </button>
          ) : null}
        </div>

        {iconOnly && !isMobile && (
          <div className="flex justify-center py-2 border-b border-[#162238]">
            <button
              onClick={() => setCollapsed(false)}
              className="p-1.5 text-slate-400 hover:text-white rounded-md cursor-pointer"
              aria-label="Expand sidebar"
              title="Expand sidebar"
            >
              <PanelLeftOpen className="w-4 h-4" />
            </button>
          </div>
        )}

        <nav className={`flex-1 overflow-y-auto ${iconOnly ? 'px-2 py-3 space-y-2' : 'px-3 py-3 space-y-3'}`} aria-label="Primary modules">
          {NAV_GROUPS.map((grp) => {
            const items = NAV_ITEMS.filter((i) => i.group === grp);
            const isOpen = iconOnly || expandedGroups[grp] !== false;
            return (
              <div key={grp}>
                {!iconOnly && (
                  <button
                    type="button"
                    onClick={() => toggleGroup(grp)}
                    className="w-full flex items-center justify-between px-2.5 py-1 mb-0.5 text-[11px] font-medium text-slate-500 hover:text-slate-300 transition-colors cursor-pointer"
                    aria-expanded={isOpen}
                  >
                    <span>{grp}</span>
                    {isOpen ? (
                      <ChevronDown className="w-3.5 h-3.5 text-slate-600" />
                    ) : (
                      <ChevronRight className="w-3.5 h-3.5 text-slate-600" />
                    )}
                  </button>
                )}
                {isOpen && (
                  <div className="space-y-0.5">
                    {items.map((item) => {
                      const Icon = item.icon;
                      const active = item.id === activeModule;
                      return (
                        <a
                          key={item.id}
                          href={`#/${item.id}`}
                          onClick={(e) => {
                            e.preventDefault();
                            onSelectModule(item.id);
                            setMobileOpen(false);
                          }}
                          title={iconOnly ? item.label : undefined}
                          aria-current={active ? 'page' : undefined}
                          className={`w-full flex items-center ${iconOnly ? 'justify-center px-0 py-2.5' : 'gap-2.5 px-3 py-2'} rounded-lg text-[13px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                            active
                              ? 'bg-blue-600/18 text-cyan-300 border border-cyan-500/25'
                              : 'text-slate-400 hover:text-slate-100 hover:bg-[#101A2E] border border-transparent'
                          }`}
                        >
                          <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                          {!iconOnly && <span className="truncate">{item.label}</span>}
                        </a>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </nav>

        <div className={`py-3.5 border-t border-[#162238] text-[11px] text-slate-400 ${iconOnly ? 'px-2 flex justify-center' : 'px-4 space-y-1'}`}>
          {iconOnly ? (
            <Cpu
              className="w-4 h-4 text-cyan-400"
              aria-label={health?.engine === 'fastapi-python' ? 'FastAPI + Scikit-learn' : 'Python 3.11 ML Engine'}
            />
          ) : (
            <>
              <div className="flex items-center gap-1.5 text-slate-300 font-medium">
                <Cpu className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span className="truncate">
                  {health?.engine === 'fastapi-sklearn' || health?.engine === 'fastapi-python'
                    ? 'FastAPI + Scikit-learn'
                    : health?.engine === 'node-only'
                      ? 'ML Backend Offline'
                      : 'Embedded Python ML (.pkl)'}
                </span>
              </div>
              <div className="text-slate-500 truncate">
                {health?.engine === 'node-only'
                  ? 'Set NETRA_API_URL or Python 3.11+'
                  : `SQLite ${health?.sqlite_version || ''} · ${isSynth ? 'Synthetic demo data' : 'Uploaded dataset'}`}
              </div>
            </>
          )}
        </div>
      </div>
    );
  };

  return (
    <div className="min-h-screen flex bg-[#060B14] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className={`hidden lg:block shrink-0 sticky top-0 h-screen transition-[width] duration-200 ${collapsed ? 'w-[68px]' : 'w-64'}`}>
        {renderSidebar(false)}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div className="w-64 h-full shadow-2xl">{renderSidebar(true)}</div>
          <div className="flex-1 bg-black/65" onClick={() => setMobileOpen(false)} />
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 min-h-14 safe-top px-4 sm:px-6 bg-[#060B14]/95 backdrop-blur-md border-b border-[#18253D] flex items-center justify-between gap-3 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 text-slate-400 hover:text-white rounded-md cursor-pointer"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline">{current.group}</span>
              <span className="text-slate-600 hidden sm:inline">/</span>
              <h1 className="font-semibold text-white truncate tracking-tight">{current.label}</h1>
            </div>
            <div className="hidden xl:flex items-center gap-2.5 text-xs pl-3 border-l border-[#1E2D45] min-w-0">
              <span className={`whitespace-nowrap ${backendOnline ? 'text-emerald-400' : 'text-amber-300'}`}>
                {backendOnline ? 'Backend online' : health ? 'Degraded mode' : 'Connecting'}
              </span>
              <span aria-hidden="true" className="text-slate-700">·</span>
              <button
                type="button"
                onClick={() => onSelectModule('monitoring')}
                className={`inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors ${
                  isLiveRunning ? 'text-cyan-300 hover:text-cyan-200' : 'text-slate-400 hover:text-slate-200'
                }`}
                title="Open Live Network Monitor"
              >
                <span
                  aria-hidden="true"
                  className={`w-1.5 h-1.5 rounded-full ${isLiveRunning ? 'bg-cyan-400 animate-pulse' : 'bg-slate-600'}`}
                />
                {isLiveRunning ? 'Live capture active' : 'Monitoring stopped'}
              </button>
              {health?.active_dataset && (
                <>
                  <span aria-hidden="true" className="text-slate-700">·</span>
                  <span className={`truncate max-w-[160px] ${isSynth ? 'text-amber-300/90' : 'text-slate-400'}`}>
                    {isSynth ? 'Synthetic demo' : `${health.active_dataset.cleaned_row_count.toLocaleString()} flows`}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {activeModule !== 'reports' && (
              <button
                onClick={() => onSelectModule('reports')}
                className="hidden sm:flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1628] hover:bg-[#15223C] border border-[#1E2D45] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <FileBarChart2 className="w-3.5 h-3.5 text-cyan-400" />
                <span>Reports</span>
              </button>
            )}
            <button
              onClick={onRefresh}
              disabled={refreshing}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1628] hover:bg-[#15223C] border border-[#1E2D45] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
              title="Refresh active view"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              <span className="hidden sm:inline">Refresh</span>
            </button>
            <button
              onClick={() => triggerDownload('/api/export/flows.csv', 'netra_flows_export.csv')}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Export CSV</span>
            </button>
            <button
              onClick={() => onSelectModule('settings')}
              aria-label="Open Settings"
              title="Settings & System"
              className={`p-1.5 rounded-lg border transition-colors cursor-pointer shrink-0 ${
                activeModule === 'settings'
                  ? 'bg-blue-600/20 border-cyan-500/35 text-cyan-300'
                  : 'bg-[#0D1628] hover:bg-[#15223C] border-[#1E2D45] text-slate-300 hover:text-white'
              }`}
            >
              <Settings className="w-4 h-4" />
            </button>
          </div>
        </header>

        {!isOnline && (
          <div className="bg-amber-950/55 border-b border-amber-500/35 px-4 py-2 flex items-center gap-2 text-xs text-amber-200 no-print">
            <WifiOff className="w-3.5 h-3.5 shrink-0 text-amber-300" />
            <span>No internet connection detected. Displaying last available state until connectivity returns.</span>
          </div>
        )}

        <main key={activeModule} className="flex-1 p-4 sm:p-6 pb-24 lg:pb-6 max-w-[1440px] w-full mx-auto page-enter">
          {children}
        </main>

        {/* Mobile Bottom Navigation Bar (Android & narrow viewports) */}
        <nav
          aria-label="Mobile quick navigation"
          className="lg:hidden fixed bottom-0 inset-x-0 z-30 bg-[#080E1B]/95 backdrop-blur-md border-t border-[#18253D] safe-bottom no-print"
        >
          <div className="grid grid-cols-5 h-16">
            {([
              { id: 'overview', label: 'Overview', icon: LayoutDashboard },
              { id: 'monitoring', label: 'Live', icon: Radio },
              { id: 'classification', label: 'Classify', icon: Network },
              { id: 'anomalies', label: 'Anomalies', icon: AlertTriangle },
            ] as Array<{ id: ModuleId; label: string; icon: React.ComponentType<{ className?: string }> }>).map((item) => {
              const Icon = item.icon;
              const active = activeModule === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectModule(item.id)}
                  className={`flex flex-col items-center justify-center gap-1 text-[10px] font-medium transition-colors cursor-pointer ${
                    active ? 'text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                  }`}
                  aria-current={active ? 'page' : undefined}
                >
                  <Icon className={`w-5 h-5 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                  <span>{item.label}</span>
                </button>
              );
            })}
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className={`flex flex-col items-center justify-center gap-1 text-[10px] font-medium transition-colors cursor-pointer ${
                !['overview', 'monitoring', 'classification', 'anomalies'].includes(activeModule)
                  ? 'text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
              aria-label="Open all modules"
            >
              <Menu className="w-5 h-5" />
              <span>More</span>
            </button>
          </div>
        </nav>
      </div>
    </div>
  );
}

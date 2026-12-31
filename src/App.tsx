import { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import { Network } from '@capacitor/network';
import { SplashScreen } from '@capacitor/splash-screen';
import { StatusBar, Style } from '@capacitor/status-bar';
import { Layout } from './components/Layout';
import { ToastProvider } from './components/ToastProvider';
import { LoadingState } from './components/UiPrimitives';
import { api } from './services/api';
import { isNativeApp, needsBackendSetup } from './services/config';
import type { HealthResponse, ModuleId } from './types/netra';

const OverviewPage = lazy(() => import('./pages/OverviewPage').then((m) => ({ default: m.OverviewPage })));
const MonitoringPage = lazy(() => import('./pages/MonitoringPage').then((m) => ({ default: m.MonitoringPage })));
const ClassificationPage = lazy(() => import('./pages/ClassificationPage').then((m) => ({ default: m.ClassificationPage })));
const AnomaliesPage = lazy(() => import('./pages/AnomaliesPage').then((m) => ({ default: m.AnomaliesPage })));
const CongestionPage = lazy(() => import('./pages/CongestionPage').then((m) => ({ default: m.CongestionPage })));
const RiskAnalysisPage = lazy(() => import('./pages/RiskAnalysisPage').then((m) => ({ default: m.RiskAnalysisPage })));
const FlowsPage = lazy(() => import('./pages/FlowsPage').then((m) => ({ default: m.FlowsPage })));
const ManagementPage = lazy(() => import('./pages/ManagementPage').then((m) => ({ default: m.ManagementPage })));
const EvaluationPage = lazy(() => import('./pages/EvaluationPage').then((m) => ({ default: m.EvaluationPage })));
const DatasetsPage = lazy(() => import('./pages/DatasetsPage').then((m) => ({ default: m.DatasetsPage })));
const ReportsPage = lazy(() => import('./pages/ReportsPage').then((m) => ({ default: m.ReportsPage })));
const SettingsPage = lazy(() => import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage })));

const VALID_MODULES: ModuleId[] = [
  'overview',
  'monitoring',
  'classification',
  'anomalies',
  'risk',
  'flows',
  'congestion',
  'management',
  'evaluation',
  'datasets',
  'reports',
  'settings',
];

function getModuleFromHash(): ModuleId {
  const raw = window.location.hash.replace(/^#\/?/, '').trim().toLowerCase();
  return (VALID_MODULES as string[]).includes(raw) ? (raw as ModuleId) : 'overview';
}

export default function App() {
  const [activeModule, setActiveModule] = useState<ModuleId>(() => getModuleFromHash());
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [liveStatus, setLiveStatus] = useState<string>('stopped');
  const [isOnline, setIsOnline] = useState<boolean>(() => (typeof navigator !== 'undefined' ? navigator.onLine : true));
  const [refreshTick, setRefreshTick] = useState(0);
  const [refreshing, setRefreshing] = useState(false);

  // Configure native Android status bar, splash screen, and connectivity listener
  useEffect(() => {
    let cleanupNetwork: (() => void) | undefined;

    if (isNativeApp()) {
      StatusBar.setStyle({ style: Style.Dark }).catch(() => {});
      StatusBar.setBackgroundColor({ color: '#060B14' }).catch(() => {});
      SplashScreen.hide().catch(() => {});

      Network.getStatus()
        .then((s) => setIsOnline(s.connected))
        .catch(() => {});
      Network.addListener('networkStatusChange', (s) => {
        setIsOnline(s.connected);
      })
        .then((handle) => {
          cleanupNetwork = () => {
            void handle.remove();
          };
        })
        .catch(() => {});
    } else {
      const onOnline = () => setIsOnline(true);
      const onOffline = () => setIsOnline(false);
      window.addEventListener('online', onOnline);
      window.addEventListener('offline', onOffline);
      cleanupNetwork = () => {
        window.removeEventListener('online', onOnline);
        window.removeEventListener('offline', onOffline);
      };
    }

    return () => {
      cleanupNetwork?.();
    };
  }, []);

  const navigate = useCallback((id: ModuleId) => {
    setActiveModule(id);
    const targetHash = `#/${id}`;
    if (window.location.hash !== targetHash) {
      window.location.hash = targetHash;
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  useEffect(() => {
    const onHashChange = () => {
      setActiveModule(getModuleFromHash());
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const fetchHealth = useCallback(async () => {
    try {
      const [h, live] = await Promise.all([
        api.health(),
        api.liveStatus().catch(() => null),
      ]);
      setHealth(h);
      if (live) setLiveStatus(live.status);
    } catch {
      // Keep previous health state if transient failure occurs
    }
  }, []);

  useEffect(() => {
    fetchHealth();
  }, [fetchHealth, refreshTick]);

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    setRefreshTick((t) => t + 1);
    await fetchHealth();
    window.setTimeout(() => setRefreshing(false), 300);
  }, [fetchHealth]);

  const showBackendBanner = needsBackendSetup() && activeModule !== 'settings';

  return (
    <ToastProvider>
      <Layout
        activeModule={activeModule}
        onSelectModule={navigate}
        health={health}
        liveStatus={liveStatus}
        isOnline={isOnline}
        onRefresh={handleRefresh}
        refreshing={refreshing}
      >
        {showBackendBanner && (
          <div className="mb-5 rounded-xl bg-[#0D192E] border border-cyan-500/35 px-4 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-200">
            <span>
              <strong>Connect NETRA Android to your Backend:</strong> Configure the HTTPS URL of your hosted FastAPI + Scikit-learn server to load datasets, ML predictions, and live monitoring.
            </span>
            <button
              type="button"
              onClick={() => navigate('settings')}
              className="px-3.5 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg whitespace-nowrap cursor-pointer"
            >
              Configure HTTPS URL
            </button>
          </div>
        )}
        <Suspense fallback={<LoadingState message="Loading module..." />}>
          {activeModule === 'overview' && (
            <OverviewPage refreshTick={refreshTick} liveStatus={liveStatus} onNavigate={navigate} />
          )}
          {activeModule === 'monitoring' && (
            <MonitoringPage refreshTick={refreshTick} onLiveStatusChange={setLiveStatus} />
          )}
          {activeModule === 'classification' && (
            <ClassificationPage refreshTick={refreshTick} onDatasetChanged={handleRefresh} onNavigate={navigate} />
          )}
          {activeModule === 'anomalies' && <AnomaliesPage refreshTick={refreshTick} />}
          {activeModule === 'congestion' && <CongestionPage refreshTick={refreshTick} />}
          {activeModule === 'risk' && <RiskAnalysisPage refreshTick={refreshTick} />}
          {activeModule === 'flows' && <FlowsPage refreshTick={refreshTick} />}
          {activeModule === 'management' && <ManagementPage refreshTick={refreshTick} />}
          {activeModule === 'evaluation' && <EvaluationPage refreshTick={refreshTick} onTrained={handleRefresh} />}
          {activeModule === 'datasets' && <DatasetsPage refreshTick={refreshTick} onDatasetChanged={handleRefresh} />}
          {activeModule === 'reports' && <ReportsPage refreshTick={refreshTick} health={health} onNavigate={navigate} />}
          {activeModule === 'settings' && <SettingsPage health={health} onSettingsSaved={handleRefresh} />}
        </Suspense>
      </Layout>
    </ToastProvider>
  );
}

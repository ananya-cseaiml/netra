import { useCallback, useEffect, useState } from 'react';
import { Layout } from './components/Layout';
import { api } from './services/api';
import type { HealthResponse, ModuleId } from './types/netra';
import { OverviewPage } from './pages/OverviewPage';
import { MonitoringPage } from './pages/MonitoringPage';
import { ClassificationPage } from './pages/ClassificationPage';
import { AnomaliesPage } from './pages/AnomaliesPage';
import { CongestionPage } from './pages/CongestionPage';
import { RiskAnalysisPage } from './pages/RiskAnalysisPage';
import { FlowsPage } from './pages/FlowsPage';
import { ManagementPage } from './pages/ManagementPage';
import { EvaluationPage } from './pages/EvaluationPage';
import { DatasetsPage } from './pages/DatasetsPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';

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
  const [refreshTick, setRefreshTick] = useState(0);
  const [refreshing, setRefreshing] = useState(false);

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
      const h = await api.health();
      setHealth(h);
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

  return (
    <Layout
      activeModule={activeModule}
      onSelectModule={navigate}
      health={health}
      onRefresh={handleRefresh}
      refreshing={refreshing}
    >
      {activeModule === 'overview' && <OverviewPage refreshTick={refreshTick} onNavigate={navigate} />}
      {activeModule === 'monitoring' && <MonitoringPage refreshTick={refreshTick} />}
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
    </Layout>
  );
}

import React, { useEffect, useState } from 'react';
import { CheckCircle2, Download, Globe, RefreshCw, RotateCcw, Save } from 'lucide-react';
import { api, testBackendConnection, triggerDownload } from '../services/api';
import {
  clearApiBaseUrl,
  getApiBaseUrl,
  getPlatformName,
  isNativeApp,
  setApiBaseUrl,
  validateApiBaseUrl,
} from '../services/config';
import type { HealthResponse, InterfaceInfo, NetraSettings } from '../types/netra';
import { ErrorBanner, LoadingState, Panel } from '../components/UiPrimitives';

export function SettingsPage({
  health,
  onSettingsSaved,
}: {
  health: HealthResponse | null;
  onSettingsSaved: () => void;
}) {
  const [settings, setSettings] = useState<NetraSettings | null>(null);
  const [interfaces, setInterfaces] = useState<InterfaceInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Backend HTTPS URL settings (works even when remote backend is offline)
  const [backendUrlInput, setBackendUrlInput] = useState(() => getApiBaseUrl());
  const [connBusy, setConnBusy] = useState(false);
  const [connError, setConnError] = useState<string | null>(null);
  const [connSuccess, setConnSuccess] = useState<string | null>(null);
  const nativeAndroid = isNativeApp();

  const handleTestBackend = async () => {
    setConnError(null);
    setConnSuccess(null);
    const check = validateApiBaseUrl(backendUrlInput, nativeAndroid);
    if (!check.ok) {
      setConnError(check.error || 'Invalid backend URL.');
      return;
    }
    if (!check.normalized) {
      setConnSuccess('Using same-origin web proxy (/api/*).');
      return;
    }
    setConnBusy(true);
    try {
      const h = await testBackendConnection(check.normalized);
      setConnSuccess(`Connected to ${h.engine} (${h.status}). SQLite ${h.sqlite_version || 'ready'}.`);
    } catch (e) {
      setConnError(e instanceof Error ? e.message : 'Backend connection failed.');
    } finally {
      setConnBusy(false);
    }
  };

  const handleSaveBackendUrl = () => {
    setConnError(null);
    setConnSuccess(null);
    const res = setApiBaseUrl(backendUrlInput);
    if (!res.ok) {
      setConnError(res.error || 'Invalid backend URL.');
      return;
    }
    setBackendUrlInput(res.normalized);
    setConnSuccess(
      res.normalized
        ? `Saved HTTPS backend URL: ${res.normalized}. Reloading settings...`
        : 'Cleared custom URL. Using same-origin web proxy (/api/*).',
    );
    onSettingsSaved();
    void load();
  };

  const handleResetBackendUrl = () => {
    clearApiBaseUrl();
    const fallback = getApiBaseUrl();
    setBackendUrlInput(fallback);
    setConnError(null);
    setConnSuccess(fallback ? `Reset to build default: ${fallback}` : 'Reset to same-origin web proxy.');
    onSettingsSaved();
    void load();
  };

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [sRes, iRes] = await Promise.all([api.getSettings(), api.interfaces()]);
      setSettings(sRes.settings);
      setInterfaces(iRes.interfaces);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load settings.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!settings) return;
    if (!(settings.congestion_moderate_pct < settings.congestion_high_pct && settings.congestion_high_pct < settings.congestion_critical_pct)) {
      setError('Congestion thresholds must be strictly increasing (Moderate < High < Critical).');
      return;
    }
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.updateSettings(settings);
      setSettings(res.settings);
      setNotice('Settings saved to SQLite and applied to active detection/congestion thresholds.');
      onSettingsSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings.');
    } finally {
      setSaving(false);
    }
  };

  const handleRetrain = async () => {
    setTraining(true);
    setError(null);
    setNotice(null);
    try {
      await api.trainModels();
      setNotice('All ML models retrained and persisted successfully.');
      onSettingsSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Retraining failed.');
    } finally {
      setTraining(false);
    }
  };

  const backendConnectionPanel = (
    <Panel
      title="Backend Connection (HTTPS API)"
      subtitle={
        nativeAndroid
          ? 'Android requires a hosted FastAPI backend served over HTTPS. Do not use localhost.'
          : `Platform: ${getPlatformName()} · Leave blank on web to use the built-in Express proxy (/api/*)`
      }
    >
      <div className="space-y-3">
        <div className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <Globe className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="url"
              inputMode="url"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={backendUrlInput}
              onChange={(e) => setBackendUrlInput(e.target.value)}
              placeholder="https://netra-api.yourdomain.com"
              className="w-full pl-9 pr-3 py-2.5 text-sm font-mono bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleTestBackend}
              disabled={connBusy}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium text-slate-200 bg-[#131F36] hover:bg-[#1B2C4B] border border-[#243656] rounded-lg cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${connBusy ? 'animate-spin' : ''}`} />
              Test
            </button>
            <button
              type="button"
              onClick={handleSaveBackendUrl}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg cursor-pointer"
            >
              <Save className="w-3.5 h-3.5" />
              Save URL
            </button>
            <button
              type="button"
              onClick={handleResetBackendUrl}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2.5 text-xs font-medium text-slate-300 hover:text-white bg-[#0F1B30] hover:bg-[#172744] border border-[#243656] rounded-lg cursor-pointer"
              title="Reset to default"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
        {connError && <ErrorBanner message={connError} />}
        {connSuccess && (
          <div className="rounded-lg bg-emerald-950/35 border border-emerald-500/35 px-3.5 py-2.5 flex items-center gap-2 text-xs text-emerald-200">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{connSuccess}</span>
          </div>
        )}
        <p className="text-[11px] text-slate-400 leading-relaxed">
          Your FastAPI backend runs separately with Scikit-learn, SQLite, and Joblib. Ensure the server enables CORS for{' '}
          <span className="font-mono text-cyan-300">https://localhost</span> and{' '}
          <span className="font-mono text-cyan-300">capacitor://localhost</span> when connecting from the Android APK.
        </p>
      </div>
    </Panel>
  );

  if (loading && !settings) {
    return (
      <div className="space-y-5">
        {backendConnectionPanel}
        <LoadingState message="Loading NETRA configuration..." />
      </div>
    );
  }
  if (!settings) {
    return (
      <div className="space-y-5">
        {backendConnectionPanel}
        <ErrorBanner message={error || 'Unable to load settings from backend.'} onRetry={load} />
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {backendConnectionPanel}
      {error && <ErrorBanner message={error} />}
      {notice && (
        <div className="rounded-lg bg-emerald-950/35 border border-emerald-500/35 px-4 py-2.5 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      <form onSubmit={handleSave} className="space-y-5">
        <Panel title="Monitoring & Threshold Configuration" subtitle="Changes persist in SQLite and immediately update risk, anomaly, and congestion levels">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Default Network Interface</label>
              <select
                value={settings.interface_name}
                onChange={(e) => setSettings({ ...settings, interface_name: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100"
              >
                {interfaces.map((i) => (
                  <option key={i.name} value={i.name}>{i.name}</option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Monitoring Duration Limit (s)</label>
              <input
                type="number"
                min={10}
                max={86400}
                value={settings.monitoring_duration_sec}
                onChange={(e) => setSettings({ ...settings, monitoring_duration_sec: Number(e.target.value) })}
                className="w-full px-3 py-2 text-sm font-mono bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Link Capacity (Mbps)</label>
              <input
                type="number"
                min={1}
                max={100000}
                value={settings.link_capacity_mbps}
                onChange={(e) => setSettings({ ...settings, link_capacity_mbps: Number(e.target.value) })}
                className="w-full px-3 py-2 text-sm font-mono bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1.5">
                Anomaly Detection Sensitivity ({settings.anomaly_sensitivity.toFixed(2)})
              </label>
              <input
                type="range"
                min={0.35}
                max={0.85}
                step={0.01}
                value={settings.anomaly_sensitivity}
                onChange={(e) => setSettings({ ...settings, anomaly_sensitivity: Number(e.target.value) })}
                className="w-full accent-cyan-400 mt-2 cursor-pointer"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Moderate Congestion Threshold (%)</label>
              <input
                type="number"
                min={10}
                max={90}
                value={settings.congestion_moderate_pct}
                onChange={(e) => setSettings({ ...settings, congestion_moderate_pct: Number(e.target.value) })}
                className="w-full px-3 py-2 text-sm font-mono bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1.5">High Congestion Threshold (%)</label>
              <input
                type="number"
                min={20}
                max={95}
                value={settings.congestion_high_pct}
                onChange={(e) => setSettings({ ...settings, congestion_high_pct: Number(e.target.value) })}
                className="w-full px-3 py-2 text-sm font-mono bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Critical Congestion Threshold (%)</label>
              <input
                type="number"
                min={30}
                max={99}
                value={settings.congestion_critical_pct}
                onChange={(e) => setSettings({ ...settings, congestion_critical_pct: Number(e.target.value) })}
                className="w-full px-3 py-2 text-sm font-mono bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-400 mb-1.5">Default Export Format</label>
              <select
                value={settings.export_format}
                onChange={(e) => setSettings({ ...settings, export_format: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-[#060B14] border border-[#24344F] rounded-lg text-slate-100"
              >
                <option value="csv">CSV Spreadsheet (.csv)</option>
                <option value="json">Structured Report (.json)</option>
              </select>
            </div>
          </div>

          <div className="mt-5 pt-4 border-t border-[#1A2740] flex flex-wrap items-center justify-end gap-3">
            <button
              type="submit"
              disabled={saving}
              className="flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors cursor-pointer disabled:opacity-60"
            >
              <Save className="w-3.5 h-3.5" />
              {saving ? 'Saving...' : 'Save Settings'}
            </button>
          </div>
        </Panel>
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Panel title="Model Management & Data Exports" subtitle="Retrain models on active dataset or download complete analysis exports">
          <div className="flex flex-wrap gap-3">
            <button
              onClick={handleRetrain}
              disabled={training}
              className="flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg cursor-pointer disabled:opacity-60"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${training ? 'animate-spin' : ''}`} />
              {training ? 'Retraining...' : 'Retrain All Models'}
            </button>
            <button
              onClick={() => triggerDownload('/api/export/flows.csv', 'netra_flows_export.csv')}
              className="flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-200 bg-[#152038] hover:bg-[#1C2B4A] border border-[#24344F] rounded-lg cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Export Flows (CSV)
            </button>
            <button
              onClick={() => triggerDownload('/api/export/report.json', 'netra_analysis_report.json')}
              className="flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-200 bg-[#152038] hover:bg-[#1C2B4A] border border-[#24344F] rounded-lg cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Download Report (JSON)
            </button>
          </div>
        </Panel>

        <Panel title="Application & Runtime Information" subtitle="Current backend engine and safety boundaries">
          <dl className="space-y-2 text-xs">
            <div className="flex justify-between border-b border-[#142036] pb-1.5">
              <dt className="text-slate-400">Application</dt>
              <dd className="text-slate-100 font-medium">NETRA v1.0</dd>
            </div>
            <div className="flex justify-between border-b border-[#142036] pb-1.5">
              <dt className="text-slate-400">Active Python Engine</dt>
              <dd className="font-mono text-cyan-300">{health?.engine || 'python-stdlib-ml'}</dd>
            </div>
            <div className="flex justify-between border-b border-[#142036] pb-1.5">
              <dt className="text-slate-400">Python / SQLite</dt>
              <dd className="font-mono text-slate-200">Python {health?.python_version || '3.11'} · SQLite {health?.sqlite_version || '3.x'}</dd>
            </div>
            <div className="flex justify-between border-b border-[#142036] pb-1.5">
              <dt className="text-slate-400">Payload Retention</dt>
              <dd className="text-emerald-400">Disabled (headers only)</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-400">Network Reconfiguration</dt>
              <dd className="text-emerald-400">Recommendation-only</dd>
            </div>
          </dl>
        </Panel>
      </div>

      {health?.table_counts && (
        <Panel title="SQLite Database Storage Status" subtitle="Live record counts across persisted NETRA tables">
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-2.5 text-xs">
            {Object.entries(health.table_counts).map(([table, count]) => (
              <div key={table} className="rounded-lg bg-[#070D19] border border-[#1E2D45] px-3 py-2">
                <div className="text-slate-400 truncate">{table.replace(/_/g, ' ')}</div>
                <div className="font-mono text-sm font-semibold text-cyan-300 mt-0.5">{count.toLocaleString()}</div>
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}

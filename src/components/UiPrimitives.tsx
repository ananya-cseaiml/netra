import React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';

export function Panel({
  title,
  subtitle,
  action,
  children,
  className = '',
}: {
  title?: string;
  subtitle?: string;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`rounded-xl bg-[#0D1526] border border-[#1E2D45] ${className}`}
    >
      {(title || action) && (
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-[#1A2740]">
          <div className="min-w-0">
            {title && (
              <h3 className="text-[15px] font-semibold text-slate-100 leading-snug">
                {title}
              </h3>
            )}
            {subtitle && (
              <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">
                {subtitle}
              </p>
            )}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </div>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function KpiMetric({
  label,
  value,
  subtext,
  tone = 'default',
}: {
  label: string;
  value: string | number;
  subtext?: string;
  tone?: 'default' | 'cyan' | 'emerald' | 'amber' | 'rose';
}) {
  const valueColor =
    tone === 'cyan'
      ? 'text-cyan-300'
      : tone === 'emerald'
      ? 'text-emerald-400'
      : tone === 'amber'
      ? 'text-amber-300'
      : tone === 'rose'
      ? 'text-rose-400'
      : 'text-white';

  return (
    <div className="rounded-xl bg-[#0D1526] border border-[#1E2D45] px-4 py-3.5 transition-colors hover:border-[#2C4163]">
      <div className="text-xs text-slate-400 truncate">{label}</div>
      <div className={`mt-1.5 text-[22px] font-semibold font-mono tabular-nums tracking-tight ${valueColor}`}>
        {value}
      </div>
      {subtext && (
        <div className="mt-1 text-[11px] text-slate-500 truncate">{subtext}</div>
      )}
    </div>
  );
}

export function LoadingState({ message = 'Loading network analytics...' }: { message?: string }) {
  return (
    <div className="rounded-xl bg-[#0D1526] border border-[#1E2D45] p-8 flex flex-col items-center justify-center gap-3 text-slate-400">
      <RefreshCw className="w-5 h-5 animate-spin text-cyan-400" />
      <p className="text-sm">{message}</p>
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="rounded-xl bg-rose-950/35 border border-rose-500/35 px-4 py-3.5 flex items-center justify-between gap-4">
      <div className="flex items-start gap-3 min-w-0">
        <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
        <p className="text-sm text-rose-200">{message}</p>
      </div>
      {onRetry && (
        <button
          onClick={onRetry}
          className="px-3 py-1.5 text-xs font-medium text-rose-100 bg-rose-600/30 hover:bg-rose-600/45 border border-rose-400/30 rounded-lg whitespace-nowrap shrink-0 transition-colors cursor-pointer"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  actionLabel,
  onAction,
}: {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="rounded-xl bg-[#0D1526] border border-[#1E2D45] p-10 text-center">
      <h3 className="text-base font-semibold text-slate-200">{title}</h3>
      <p className="text-sm text-slate-400 mt-1.5 max-w-md mx-auto">{description}</p>
      {actionLabel && onAction && (
        <button
          onClick={onAction}
          className="mt-4 px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors cursor-pointer"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes.toFixed(0)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatTimeShort(ts: string): string {
  try {
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return ts.slice(11, 16) || ts;
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  } catch {
    return ts;
  }
}

export function riskTextColor(level: string): string {
  if (level === 'High Risk') return 'text-rose-400';
  if (level === 'Medium Risk') return 'text-amber-300';
  return 'text-emerald-400';
}

export function congestionTextColor(level: string): string {
  if (level === 'Critical') return 'text-rose-400';
  if (level === 'High') return 'text-amber-300';
  if (level === 'Moderate') return 'text-cyan-300';
  return 'text-emerald-400';
}

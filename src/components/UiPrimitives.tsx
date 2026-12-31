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
      className={`rounded-xl bg-[#0B1221]/92 border border-[#1B2A42] transition-colors ${className}`}
    >
      {(title || action) && (
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-[#17243B]">
          <div className="min-w-0">
            {title && (
              <h3 className="text-[14px] font-semibold text-slate-100 leading-snug tracking-tight">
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
    <div className="rounded-xl bg-[#0B1221]/92 border border-[#1B2A42] px-4 py-3.5 transition-all duration-150 hover:border-[#2C4266] hover:bg-[#0D1629]">
      <div className="text-[11px] font-medium text-slate-400 truncate">{label}</div>
      <div className={`mt-1.5 text-[22px] font-semibold font-mono tabular-nums tracking-tight leading-tight ${valueColor}`}>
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
    <div className="rounded-xl bg-[#0B1221]/92 border border-[#1B2A42] p-8 space-y-5">
      <div className="flex items-center justify-center gap-3 text-slate-400">
        <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
        <p className="text-sm">{message}</p>
      </div>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="h-16 rounded-lg bg-[#111C31]/70 animate-pulse border border-[#192842]" />
        ))}
      </div>
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="rounded-xl bg-rose-950/35 border border-rose-500/35 px-4 py-3.5 flex items-center justify-between gap-4">
      <div className="flex items-start gap-3 min-w-0">
        <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
        <p className="text-sm text-rose-200 break-words">{message}</p>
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
    <div className="rounded-xl bg-[#0B1221]/92 border border-[#1B2A42] p-10 text-center">
      <h3 className="text-base font-semibold text-slate-200">{title}</h3>
      <p className="text-sm text-slate-400 mt-1.5 max-w-md mx-auto leading-relaxed">{description}</p>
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

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  destructive = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-[70] flex items-center justify-center bg-black/70 backdrop-blur-sm p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="netra-confirm-title"
    >
      <div className="w-full max-w-md rounded-xl bg-[#0B1324] border border-[#223452] p-6 shadow-2xl">
        <h3 id="netra-confirm-title" className="text-base font-semibold text-white">
          {title}
        </h3>
        <p className="text-sm text-slate-400 mt-2 leading-relaxed">{description}</p>
        <div className="mt-6 flex items-center justify-end gap-2.5">
          <button
            type="button"
            onClick={onCancel}
            className="px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#131F36] hover:bg-[#1B2B49] border border-[#243756] rounded-lg transition-colors cursor-pointer"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className={`px-3.5 py-2 text-xs font-medium text-white rounded-lg transition-colors cursor-pointer ${
              destructive ? 'bg-rose-600 hover:bg-rose-500' : 'bg-blue-600 hover:bg-blue-500'
            }`}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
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

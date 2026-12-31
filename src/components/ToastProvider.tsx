import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

export type ToastKind = 'success' | 'error' | 'info' | 'warning';

interface ToastItem {
  id: string;
  kind: ToastKind;
  title: string;
  description?: string;
}

interface ToastContextValue {
  notify: (opts: { kind?: ToastKind; title: string; description?: string; durationMs?: number }) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);

  const dismiss = useCallback((id: string) => {
    setItems((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const notify = useCallback(
    ({
      kind = 'info',
      title,
      description,
      durationMs = 4500,
    }: {
      kind?: ToastKind;
      title: string;
      description?: string;
      durationMs?: number;
    }) => {
      const id = `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      setItems((prev) => [...prev.slice(-3), { id, kind, title, description }]);
      if (durationMs > 0) {
        window.setTimeout(() => dismiss(id), durationMs);
      }
    },
    [dismiss],
  );

  const value = useMemo(() => ({ notify }), [notify]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        aria-live="polite"
        aria-atomic="false"
        className="fixed bottom-4 right-4 z-[80] flex flex-col gap-2.5 max-w-sm w-[calc(100vw-2rem)] pointer-events-none no-print"
      >
        {items.map((toast) => {
          const border =
            toast.kind === 'success'
              ? 'border-emerald-500/35'
              : toast.kind === 'error'
              ? 'border-rose-500/40'
              : toast.kind === 'warning'
              ? 'border-amber-500/35'
              : 'border-cyan-500/35';
          const Icon =
            toast.kind === 'success'
              ? CheckCircle2
              : toast.kind === 'error' || toast.kind === 'warning'
              ? AlertCircle
              : Info;
          const iconColor =
            toast.kind === 'success'
              ? 'text-emerald-400'
              : toast.kind === 'error'
              ? 'text-rose-400'
              : toast.kind === 'warning'
              ? 'text-amber-300'
              : 'text-cyan-400';

          return (
            <div
              key={toast.id}
              role="status"
              className={`pointer-events-auto rounded-xl bg-[#0B1324]/95 backdrop-blur-md border ${border} px-4 py-3 shadow-xl shadow-black/40 flex items-start gap-3 transition-all`}
            >
              <Icon className={`w-4 h-4 shrink-0 mt-0.5 ${iconColor}`} />
              <div className="min-w-0 flex-1">
                <div className="text-xs font-semibold text-slate-100 leading-snug">{toast.title}</div>
                {toast.description && (
                  <div className="text-[11px] text-slate-400 mt-0.5 leading-relaxed break-words">
                    {toast.description}
                  </div>
                )}
              </div>
              <button
                type="button"
                onClick={() => dismiss(toast.id)}
                className="text-slate-500 hover:text-slate-200 transition-colors cursor-pointer shrink-0"
                aria-label="Dismiss notification"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    return {
      notify: () => {
        /* fallback when used outside provider */
      },
    };
  }
  return ctx;
}

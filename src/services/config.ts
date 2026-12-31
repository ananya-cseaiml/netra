import { Capacitor } from '@capacitor/core';

const STORAGE_KEY = 'netra_api_base_url';

export function isNativeApp(): boolean {
  try {
    return Capacitor.isNativePlatform();
  } catch {
    return false;
  }
}

export function getPlatformName(): 'android' | 'ios' | 'web' {
  try {
    const p = Capacitor.getPlatform();
    if (p === 'android' || p === 'ios') return p;
  } catch {
    // ignore
  }
  return 'web';
}

function readEnvBaseUrl(): string {
  const raw = (import.meta.env.VITE_API_BASE_URL || '').trim();
  return raw ? raw.replace(/\/+$/, '') : '';
}

export function getStoredApiBaseUrl(): string {
  try {
    return (window.localStorage.getItem(STORAGE_KEY) || '').trim().replace(/\/+$/, '');
  } catch {
    return '';
  }
}

export function getApiBaseUrl(): string {
  const stored = getStoredApiBaseUrl();
  if (stored) return stored;
  return readEnvBaseUrl();
}

export interface ApiUrlValidation {
  ok: boolean;
  normalized: string;
  error?: string;
}

export function validateApiBaseUrl(raw: string, requireHttps = isNativeApp()): ApiUrlValidation {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) {
    if (isNativeApp()) {
      return {
        ok: false,
        normalized: '',
        error: 'Enter the HTTPS URL of your hosted NETRA FastAPI backend (e.g., https://netra-api.yourdomain.com).',
      };
    }
    return { ok: true, normalized: '' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      ok: false,
      normalized: '',
      error: 'Enter a valid full URL starting with https:// (for example, https://netra-api.example.com).',
    };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return {
      ok: false,
      normalized: '',
      error: 'Only https:// URLs (or http:// on local web development) are supported.',
    };
  }

  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '0.0.0.0';
  if (requireHttps && parsed.protocol !== 'https:') {
    return {
      ok: false,
      normalized: '',
      error: 'Android builds enforce HTTPS. Configure an https:// backend URL instead of http://.',
    };
  }
  if (isNativeApp() && isLoopback) {
    return {
      ok: false,
      normalized: '',
      error: 'localhost points to the Android device itself, not your computer. Use your hosted HTTPS backend URL.',
    };
  }

  // Strip trailing /api if the user pasted .../api
  const cleanPath = parsed.pathname.replace(/\/+$/, '').replace(/\/api$/i, '');
  const normalized = `${parsed.origin}${cleanPath}`;
  return { ok: true, normalized };
}

export function setApiBaseUrl(raw: string): ApiUrlValidation {
  const check = validateApiBaseUrl(raw, isNativeApp());
  if (!check.ok) return check;
  try {
    if (check.normalized) {
      window.localStorage.setItem(STORAGE_KEY, check.normalized);
    } else {
      window.localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    return {
      ok: false,
      normalized: '',
      error: 'Could not save backend URL to device storage.',
    };
  }
  return check;
}

export function clearApiBaseUrl(): void {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
}

export function apiUrl(path: string): string {
  const base = getApiBaseUrl();
  if (!base) return path;
  const rel = path.startsWith('/') ? path : `/${path}`;
  return `${base}${rel}`;
}

export function needsBackendSetup(): boolean {
  return isNativeApp() && !getApiBaseUrl();
}

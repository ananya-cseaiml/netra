import express, { Request, Response } from 'express';
import { createServer as createViteServer } from 'vite';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { spawn, spawnSync } from 'child_process';
import dotenv from 'dotenv';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const RAW_FASTAPI_URL = (process.env.NETRA_API_URL || '').trim().replace(/\/+$/, '');
function isValidHttpUrl(val: string): boolean {
  try {
    const parsed = new URL(val);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}
const FASTAPI_URL = RAW_FASTAPI_URL && isValidHttpUrl(RAW_FASTAPI_URL) ? RAW_FASTAPI_URL : '';
const MAX_UPLOAD_MB = Math.max(1, Math.min(100, Number(process.env.NETRA_MAX_UPLOAD_MB || 25)));
const ROOT_DIR = process.cwd();
const BACKEND_DIR = path.resolve(ROOT_DIR, 'backend');
const ENGINE_SCRIPT = path.resolve(BACKEND_DIR, 'netra_engine.py');
const DATASETS_DIR = path.resolve(BACKEND_DIR, 'datasets');
const ALLOWED_EXTS = new Set(['.csv', '.pcap', '.pcapng']);

fs.mkdirSync(DATASETS_DIR, { recursive: true });

// ---------------------------------------------------------------------------
// Cross-platform Python 3 Executable Resolution (Windows py/python + Unix)
// ---------------------------------------------------------------------------
interface PythonCmd {
  bin: string;
  prefixArgs: string[];
  label: string;
}

function probePython(bin: string, prefixArgs: string[]): string | null {
  try {
    const res = spawnSync(bin, [...prefixArgs, '--version'], {
      shell: false,
      timeout: 4000,
      encoding: 'utf-8',
    });
    if (res.status === 0) {
      const text = `${res.stdout || ''} ${res.stderr || ''}`.trim();
      if (/Python\s+3\./i.test(text)) return text;
    }
  } catch {
    // candidate not available
  }
  return null;
}

function resolvePythonCommand(): PythonCmd {
  const configured = (process.env.NETRA_PYTHON_BIN || '').trim();
  if (configured) {
    // Support values like "py -3" or full path "C:\Python311\python.exe"
    const parts = configured.includes(' ') && !fs.existsSync(configured)
      ? configured.split(/\s+/).filter(Boolean)
      : [configured];
    const bin = parts[0];
    const prefixArgs = parts.slice(1);
    const ver = probePython(bin, prefixArgs);
    if (ver) {
      return { bin, prefixArgs, label: `${configured} (${ver})` };
    }
    console.warn(
      `NETRA Warning: Configured NETRA_PYTHON_BIN="${configured}" could not run Python 3; ` +
      `falling back to auto-detected Python 3.`,
    );
  }

  const candidates: Array<[string, string[]]> =
    process.platform === 'win32'
      ? [['py', ['-3']], ['python', []], ['python3', []]]
      : [['python3', []], ['python', []]];

  for (const [bin, prefixArgs] of candidates) {
    const ver = probePython(bin, prefixArgs);
    if (ver) {
      return { bin, prefixArgs, label: `${[bin, ...prefixArgs].join(' ')} (${ver})` };
    }
  }

  throw new Error(
    'Python 3 interpreter not found. Install Python 3.11+ or set NETRA_PYTHON_BIN ' +
    '(e.g. Windows PowerShell: $env:NETRA_PYTHON_BIN="py" or Linux/macOS: export NETRA_PYTHON_BIN=python3).',
  );
}

let cachedPythonCmd: PythonCmd | null = null;
function getPythonCmd(): PythonCmd {
  if (!cachedPythonCmd) {
    cachedPythonCmd = resolvePythonCommand();
  }
  return cachedPythonCmd;
}

// ---------------------------------------------------------------------------
// Multer Upload Handlers (Memory for FastAPI Proxy, Confined Disk for Embedded)
// ---------------------------------------------------------------------------
const fileFilter: multer.Options['fileFilter'] = (_req, file, cb) => {
  const ext = path.extname(file.originalname || '').toLowerCase();
  if (!ALLOWED_EXTS.has(ext)) {
    cb(new Error('Only .csv, .pcap, and .pcapng files are accepted.'));
    return;
  }
  cb(null, true);
};

const uploadToMemory = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_MB * 1024 * 1024 },
  fileFilter,
});

const diskStorage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, DATASETS_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    const safeExt = ALLOWED_EXTS.has(ext) ? ext : '.bin';
    cb(null, `upload_${crypto.randomBytes(6).toString('hex')}${safeExt}`);
  },
});

const uploadToDisk = multer({
  storage: diskStorage,
  limits: { fileSize: MAX_UPLOAD_MB * 1024 * 1024 },
  fileFilter,
});

// ---------------------------------------------------------------------------
// Consistent FastAPI Proxy (No Split-Brain Fallback When NETRA_API_URL Is Set)
// ---------------------------------------------------------------------------
async function proxyToFastApi(req: Request, res: Response, timeoutMs = 60000): Promise<void> {
  const targetUrl = `${FASTAPI_URL}${req.originalUrl}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const headers: Record<string, string> = {};
    const fetchOpts: RequestInit = {
      method: req.method,
      headers,
      signal: controller.signal,
    };

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      if (req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0) {
        fetchOpts.body = JSON.stringify(req.body);
        headers['content-type'] = 'application/json';
      }
    }

    const upstream = await fetch(targetUrl, fetchOpts);
    clearTimeout(timer);

    const contentType = upstream.headers.get('content-type') || 'application/json';
    const disposition = upstream.headers.get('content-disposition');
    res.status(upstream.status).setHeader('Content-Type', contentType);
    if (disposition) {
      res.setHeader('Content-Disposition', disposition);
    }
    const buf = Buffer.from(await upstream.arrayBuffer());
    res.send(buf);
  } catch (err) {
    clearTimeout(timer);
    const reason = err instanceof Error && err.name === 'AbortError'
      ? `timed out after ${Math.round(timeoutMs / 1000)}s`
      : 'is unreachable';
    res.status(503).json({
      error:
        `Configured FastAPI backend (${FASTAPI_URL}) ${reason}. ` +
        `Start FastAPI (uvicorn main:app --host 127.0.0.1 --port 8000) or unset NETRA_API_URL to use the embedded Python engine consistently.`,
      backend_mode: 'fastapi-unavailable',
    });
  }
}

async function proxyUploadToFastApi(req: Request, res: Response): Promise<void> {
  uploadToMemory.single('file')(req, res, async (uploadErr) => {
    if (uploadErr) {
      handleError(res, uploadErr, 400);
      return;
    }
    if (!req.file) {
      res.status(400).json({ error: 'No file provided. Select a .csv, .pcap, or .pcapng file.' });
      return;
    }
    const safeName = path.basename(req.file.originalname || 'dataset.csv');
    const formData = new FormData();
    const blob = new Blob([new Uint8Array(req.file.buffer)], {
      type: req.file.mimetype || 'application/octet-stream',
    });
    formData.append('file', blob, safeName);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 90000);
    try {
      const upstream = await fetch(`${FASTAPI_URL}/api/datasets/upload`, {
        method: 'POST',
        body: formData,
        signal: controller.signal,
      });
      clearTimeout(timer);
      const ct = upstream.headers.get('content-type') || 'application/json';
      const body = Buffer.from(await upstream.arrayBuffer());
      res.status(upstream.status).setHeader('Content-Type', ct).send(body);
    } catch (err) {
      clearTimeout(timer);
      const msg = err instanceof Error && err.name === 'AbortError'
        ? `Upload to FastAPI (${FASTAPI_URL}) timed out.`
        : `Could not reach FastAPI backend (${FASTAPI_URL}) for dataset upload. Ensure FastAPI is running so uploads and queries share the same database.`;
      res.status(503).json({ error: msg, backend_mode: 'fastapi-unavailable' });
    }
  });
}

// ---------------------------------------------------------------------------
// Embedded Python ML Engine Runner (Safe stdin JSON, shell: false)
// ---------------------------------------------------------------------------
function runPythonEngine(action: string, payload: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
  const py = getPythonCmd();
  const childEnv: NodeJS.ProcessEnv = { ...process.env };
  const rawDb = (childEnv.NETRA_DB_PATH || '').trim();
  if (rawDb && !/\.(db|sqlite|sqlite3)$/i.test(rawDb) && rawDb !== ':memory:') {
    delete childEnv.NETRA_DB_PATH;
  }
  return new Promise((resolve, reject) => {
    const proc = spawn(py.bin, [...py.prefixArgs, ENGINE_SCRIPT, action], {
      cwd: ROOT_DIR,
      shell: false,
      env: childEnv,
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      proc.kill('SIGTERM');
      reject(new Error('Python engine execution timed out.'));
    }, 60000);

    proc.stdout.on('data', (chunk) => { stdout += chunk.toString(); });
    proc.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
    proc.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    proc.on('close', (code) => {
      clearTimeout(timer);
      try {
        const parsed = JSON.parse(stdout.trim() || '{}');
        if (code !== 0 || parsed.error) {
          reject(new Error(String(parsed.error || stderr || `Python exited with code ${code}`)));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new Error(stderr.trim() || `Unexpected response from Python engine (code ${code}).`));
      }
    });
    proc.stdin.write(JSON.stringify(payload));
    proc.stdin.end();
  });
}

function handleError(res: Response, err: unknown, status = 500) {
  const message = err instanceof Error ? err.message : 'Unexpected server error.';
  res.status(status).json({ error: message });
}

async function startServer() {
  if (RAW_FASTAPI_URL && !FASTAPI_URL) {
    console.warn('NETRA Warning: NETRA_API_URL is not a valid http:// or https:// URL; using embedded Python engine consistently.');
  }
  const rawDbCheck = (process.env.NETRA_DB_PATH || '').trim();
  if (rawDbCheck && !/\.(db|sqlite|sqlite3)$/i.test(rawDbCheck) && rawDbCheck !== ':memory:') {
    console.warn('NETRA Warning: NETRA_DB_PATH does not end with .db/.sqlite/.sqlite3; defaulting to backend/netra.db.');
  }

  // Verify Python early only when running in embedded mode (no external FastAPI URL)
  let pythonLabel = '';
  if (!FASTAPI_URL) {
    try {
      pythonLabel = getPythonCmd().label;
    } catch (err) {
      console.error('NETRA Startup Error:', err instanceof Error ? err.message : err);
      process.exit(1);
    }
  }

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));

  // Unified FastAPI mode: ALL /api/* routes (including uploads) go strictly to FastAPI
  if (FASTAPI_URL) {
    app.post('/api/datasets/upload', (req, res) => {
      void proxyUploadToFastApi(req, res);
    });
    app.use('/api', (req, res) => {
      const timeout = req.path === '/models/train' || req.path.includes('/select') ? 90000 : 30000;
      void proxyToFastApi(req, res, timeout);
    });
  } else {
    // Unified Embedded Python 3.11+ engine mode (SQLite + pure-Python ML)
    app.get('/api/health', async (_req, res) => {
      try {
        res.json(await runPythonEngine('health'));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/overview', async (_req, res) => {
      try {
        res.json(await runPythonEngine('overview'));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/interfaces', async (_req, res) => {
      try {
        res.json(await runPythonEngine('interfaces'));
      } catch (e) { handleError(res, e); }
    });

    app.post('/api/monitor/start', async (req, res) => {
      try {
        res.json(await runPythonEngine('monitor_start', req.body || {}));
      } catch (e) { handleError(res, e, 400); }
    });

    app.post('/api/monitor/poll', async (req, res) => {
      try {
        const sid = String(req.query.session_id || req.body?.session_id || '');
        res.json(await runPythonEngine('monitor_poll', { session_id: sid }));
      } catch (e) { handleError(res, e, 404); }
    });

    app.post('/api/monitor/stop', async (req, res) => {
      try {
        const sid = String(req.query.session_id || req.body?.session_id || '');
        res.json(await runPythonEngine('monitor_stop', { session_id: sid }));
      } catch (e) { handleError(res, e, 400); }
    });

    app.get('/api/classification', async (_req, res) => {
      try {
        res.json(await runPythonEngine('classification'));
      } catch (e) { handleError(res, e); }
    });

    app.post('/api/classification/predict', async (req, res) => {
      try {
        res.json(await runPythonEngine('classify_single', req.body || {}));
      } catch (e) { handleError(res, e, 400); }
    });

    app.get('/api/anomalies', async (_req, res) => {
      try {
        res.json(await runPythonEngine('anomalies'));
      } catch (e) { handleError(res, e); }
    });

    app.post('/api/anomalies/sensitivity', async (req, res) => {
      try {
        res.json(await runPythonEngine('set_sensitivity', { threshold: Number(req.body?.threshold ?? 0.58) }));
      } catch (e) { handleError(res, e, 400); }
    });

    app.get('/api/congestion', async (_req, res) => {
      try {
        res.json(await runPythonEngine('congestion'));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/risk', async (_req, res) => {
      try {
        res.json(await runPythonEngine('risk'));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/flows', async (req, res) => {
      try {
        res.json(await runPythonEngine('flows', {
          search: String(req.query.search || ''),
          risk_level: String(req.query.risk_level || 'All'),
          category: String(req.query.category || 'All'),
          protocol: String(req.query.protocol || 'All'),
          status: String(req.query.status || 'All'),
          date_from: String(req.query.date_from || ''),
          date_to: String(req.query.date_to || ''),
          sort_by: String(req.query.sort_by || 'risk_score'),
          sort_dir: String(req.query.sort_dir || 'desc'),
          page: Number(req.query.page || 1),
          page_size: Number(req.query.page_size || 15),
        }));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/recommendations', async (_req, res) => {
      try {
        res.json(await runPythonEngine('recommendations'));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/evaluation', async (_req, res) => {
      try {
        res.json(await runPythonEngine('evaluation'));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/predictions', async (req, res) => {
      try {
        const limit = Number(req.query.limit || 25);
        res.json(await runPythonEngine('prediction_history', { limit }));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/datasets', async (_req, res) => {
      try {
        res.json(await runPythonEngine('datasets'));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/datasets/sample.csv', async (_req, res) => {
      try {
        const data = await runPythonEngine('dataset_sample_csv');
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="netra_sample_template.csv"');
        res.send(String(data.csv || ''));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/datasets/:id/preview', async (req, res) => {
      try {
        res.json(await runPythonEngine('dataset_preview', { dataset_id: req.params.id }));
      } catch (e) { handleError(res, e, 404); }
    });

    app.post('/api/datasets/upload', (req, res) => {
      uploadToDisk.single('file')(req, res, async (uploadErr) => {
        if (uploadErr) {
          handleError(res, uploadErr, 400);
          return;
        }
        if (!req.file) {
          res.status(400).json({ error: 'No file provided. Select a .csv, .pcap, or .pcapng file.' });
          return;
        }
        const resolved = path.resolve(req.file.path);
        if (!resolved.startsWith(DATASETS_DIR + path.sep)) {
          res.status(400).json({ error: 'Rejected file path outside datasets directory.' });
          return;
        }
        try {
          const result = await runPythonEngine('dataset_upload', {
            file_path: resolved,
            original_name: path.basename(req.file.originalname || 'dataset.csv'),
          });
          res.json(result);
        } catch (e) {
          try { fs.unlinkSync(resolved); } catch { /* ignore cleanup error */ }
          handleError(res, e, 400);
        }
      });
    });

    app.post('/api/datasets/:id/select', async (req, res) => {
      try {
        res.json(await runPythonEngine('dataset_select', { dataset_id: req.params.id }));
      } catch (e) { handleError(res, e, 400); }
    });

    app.delete('/api/datasets/:id', async (req, res) => {
      try {
        res.json(await runPythonEngine('dataset_delete', { dataset_id: req.params.id }));
      } catch (e) { handleError(res, e, 400); }
    });

    app.post('/api/datasets/synthetic', async (req, res) => {
      try {
        res.json(await runPythonEngine('dataset_generate_synthetic', {
          windows: Number(req.body?.windows || req.query.windows || 60),
        }));
      } catch (e) { handleError(res, e, 400); }
    });

    app.post('/api/models/train', async (req, res) => {
      try {
        res.json(await runPythonEngine('train', { dataset_id: req.body?.dataset_id || null }));
      } catch (e) { handleError(res, e, 400); }
    });

    app.get('/api/history', async (req, res) => {
      try {
        const limit = Number(req.query.limit || 25);
        res.json(await runPythonEngine('history', { limit }));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/settings', async (_req, res) => {
      try {
        res.json(await runPythonEngine('settings_get'));
      } catch (e) { handleError(res, e); }
    });

    app.put('/api/settings', async (req, res) => {
      try {
        res.json(await runPythonEngine('settings_update', req.body || {}));
      } catch (e) { handleError(res, e, 400); }
    });

    app.get('/api/export/flows.csv', async (req, res) => {
      try {
        const data = await runPythonEngine('export_flows_csv', {
          search: String(req.query.search || ''),
          risk_level: String(req.query.risk_level || 'All'),
          category: String(req.query.category || 'All'),
          protocol: String(req.query.protocol || 'All'),
          status: String(req.query.status || 'All'),
        });
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="netra_flows_export.csv"');
        res.send(String(data.csv || ''));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/export/report.json', async (_req, res) => {
      try {
        const data = await runPythonEngine('export_report');
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="netra_analysis_report.json"');
        res.send(JSON.stringify(data, null, 2));
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/export/recommendations.json', async (_req, res) => {
      try {
        const data = await runPythonEngine('recommendations');
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="netra_recommendations.json"');
        res.send(JSON.stringify(data, null, 2));
      } catch (e) { handleError(res, e); }
    });
  }

  // Mount Vite middleware in dev or serve static production build
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(ROOT_DIR, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NETRA server listening on http://localhost:${PORT}`);
    if (FASTAPI_URL) {
      console.log(`Backend mode: FastAPI + Scikit-learn proxy (${FASTAPI_URL}) — all /api/* routes & uploads forwarded exclusively`);
    } else {
      console.log(`Backend mode: Embedded Python ML engine via ${pythonLabel}`);
    }
  });
}

startServer().catch((err) => {
  console.error('Failed to start NETRA server:', err);
  process.exit(1);
});

import express, { Request, Response } from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import os from 'os';
import crypto from 'crypto';
import { spawn, spawnSync } from 'child_process';
import dotenv from 'dotenv';

dotenv.config({ quiet: true });

const rawPort = Number(process.env.PORT);
const PORT = Number.isFinite(rawPort) && rawPort > 0 ? rawPort : 3000;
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
let DATASETS_DIR = path.resolve(BACKEND_DIR, 'datasets');
const ALLOWED_EXTS = new Set(['.csv', '.pcap', '.pcapng']);

try {
  fs.mkdirSync(DATASETS_DIR, { recursive: true });
} catch {
  DATASETS_DIR = path.join(os.tmpdir(), 'netra', 'datasets');
  try {
    fs.mkdirSync(DATASETS_DIR, { recursive: true });
  } catch {
    console.warn(`NETRA Warning: Could not create writable datasets directory at ${DATASETS_DIR}.`);
  }
}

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

function findPythonCommand(): PythonCmd | null {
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
      : [
          ['python3', []],
          ['python', []],
          ['/usr/bin/python3', []],
          ['/usr/local/bin/python3', []],
          ['/opt/homebrew/bin/python3', []],
        ];

  for (const [bin, prefixArgs] of candidates) {
    const ver = probePython(bin, prefixArgs);
    if (ver) {
      return { bin, prefixArgs, label: `${[bin, ...prefixArgs].join(' ')} (${ver})` };
    }
  }

  return null;
}

let pythonCmdResolved = false;
let cachedPythonCmd: PythonCmd | null = null;
function getPythonCmd(): PythonCmd | null {
  if (!pythonCmdResolved) {
    cachedPythonCmd = findPythonCommand();
    pythonCmdResolved = true;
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

async function proxySseToFastApi(req: Request, res: Response): Promise<void> {
  const targetUrl = `${FASTAPI_URL}${req.originalUrl}`;
  const controller = new AbortController();
  req.on('close', () => controller.abort());
  try {
    const upstream = await fetch(targetUrl, {
      method: 'GET',
      headers: { Accept: 'text/event-stream' },
      signal: controller.signal,
    });
    if (!upstream.ok || !upstream.body) {
      res.status(upstream.status || 503).json({
        error: `FastAPI live stream returned HTTP ${upstream.status}.`,
      });
      return;
    }
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const reader = upstream.body.getReader();
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      res.write(Buffer.from(value));
    }
    res.end();
  } catch (err) {
    if (req.destroyed || (err instanceof Error && err.name === 'AbortError')) {
      if (!res.writableEnded) res.end();
      return;
    }
    if (!res.headersSent) {
      res.status(503).json({
        error: `Could not connect to FastAPI live stream (${FASTAPI_URL}).`,
        backend_mode: 'fastapi-unavailable',
      });
    } else if (!res.writableEnded) {
      res.end();
    }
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
  if (!py) {
    return Promise.reject(
      new Error(
        'Python 3 is not installed in this runtime environment. ' +
        'Set NETRA_API_URL to a running FastAPI backend or install Python 3.11+ to enable embedded ML processing.',
      ),
    );
  }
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

  // Detect Python early in embedded mode WITHOUT exiting the HTTP server if absent
  // (minimal Node.js Cloud Run containers may not bundle Python 3).
  let pythonCmd: PythonCmd | null = null;
  if (!FASTAPI_URL) {
    pythonCmd = getPythonCmd();
    if (!pythonCmd) {
      console.warn(
        'NETRA Warning: Python 3 interpreter not found in this container. ' +
        'Starting web server in degraded mode so health checks succeed. ' +
        'Set NETRA_API_URL to a FastAPI backend or run locally with Python 3.11+ for ML features.',
      );
    }
  }

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));

  // ---------------------------------------------------------------------------
  // Embedded OS-Counter Live Capture Tracker (/proc/net/dev deltas, zero fake packets)
  // ---------------------------------------------------------------------------
  interface EmbeddedHistoryPoint {
    timestamp: string;
    upload_kbps: number;
    download_kbps: number;
    packet_rate_pps: number;
    total_bytes: number;
    active_flows: number;
    tcp_packets: number;
    udp_packets: number;
    icmp_packets: number;
    other_packets: number;
  }
  interface EmbeddedLiveEvent {
    id: string;
    timestamp: string;
    level: string;
    message: string;
  }
  const liveState = {
    status: 'stopped' as 'stopped' | 'running' | 'error',
    mode: 'live_counters' as 'live_scapy' | 'live_counters',
    session_id: null as string | null,
    interface_name: null as string | null,
    local_ips: [] as string[],
    started_at: null as string | null,
    stopped_at: null as string | null,
    duration_limit_sec: 300,
    last_error: null as string | null,
    total_packets: 0,
    incoming_packets: 0,
    outgoing_packets: 0,
    total_bytes: 0,
    bytes_in: 0,
    bytes_out: 0,
    upload_bps: 0,
    download_bps: 0,
    packet_rate_pps: 0,
    history: [] as EmbeddedHistoryPoint[],
    events: [] as EmbeddedLiveEvent[],
    baseRxBytes: 0,
    baseTxBytes: 0,
    baseRxPackets: 0,
    baseTxPackets: 0,
    prevRxBytes: 0,
    prevTxBytes: 0,
    prevPackets: 0,
    prevTsMs: 0,
    startedAtMs: 0,
    sampling: false,
    timer: null as ReturnType<typeof setInterval> | null,
  };

  const pushLiveEvent = (level: string, message: string) => {
    liveState.events.unshift({
      id: crypto.randomBytes(4).toString('hex'),
      timestamp: new Date().toISOString(),
      level,
      message,
    });
    if (liveState.events.length > 60) liveState.events.length = 60;
  };

  const resetLiveMetrics = () => {
    liveState.total_packets = 0;
    liveState.incoming_packets = 0;
    liveState.outgoing_packets = 0;
    liveState.total_bytes = 0;
    liveState.bytes_in = 0;
    liveState.bytes_out = 0;
    liveState.upload_bps = 0;
    liveState.download_bps = 0;
    liveState.packet_rate_pps = 0;
    liveState.history = [];
    liveState.events = [];
  };

  const stopEmbeddedLive = async (reason?: string) => {
    if (liveState.timer) {
      clearInterval(liveState.timer);
      liveState.timer = null;
    }
    const wasRunning = liveState.status === 'running';
    const sid = liveState.session_id;
    liveState.status = 'stopped';
    liveState.stopped_at = new Date().toISOString();
    liveState.upload_bps = 0;
    liveState.download_bps = 0;
    liveState.packet_rate_pps = 0;
    if (wasRunning) {
      pushLiveEvent('info', reason || `Stopped OS counter monitoring on ${liveState.interface_name || 'interface'}.`);
    }
    if (sid && getPythonCmd()) {
      try {
        await runPythonEngine('monitor_stop', { session_id: sid });
      } catch {
        // non-fatal cleanup
      }
    }
  };

  const buildEmbeddedSnapshot = () => ({
    status: liveState.status,
    mode: liveState.mode,
    session_id: liveState.session_id,
    interface_name: liveState.interface_name,
    local_ips: liveState.local_ips,
    started_at: liveState.started_at,
    stopped_at: liveState.stopped_at,
    duration_limit_sec: liveState.duration_limit_sec,
    scapy_available: false,
    psutil_available: false,
    supports_raw_capture: false,
    last_error: liveState.last_error,
    direction_method:
      'Direction comes directly from Linux OS kernel RX (Incoming/Download) and TX (Outgoing/Upload) counters in /proc/net/dev. ' +
      'Per-packet headers and protocol breakdowns require local FastAPI + Scapy + Npcap/Admin.',
    stats: {
      total_packets: liveState.total_packets,
      incoming_packets: liveState.incoming_packets,
      outgoing_packets: liveState.outgoing_packets,
      total_bytes: liveState.total_bytes,
      bytes_in: liveState.bytes_in,
      bytes_out: liveState.bytes_out,
      upload_bps: Number(liveState.upload_bps.toFixed(2)),
      download_bps: Number(liveState.download_bps.toFixed(2)),
      upload_kbps: Number((liveState.upload_bps / 1000).toFixed(2)),
      download_kbps: Number((liveState.download_bps / 1000).toFixed(2)),
      packet_rate_pps: Number(liveState.packet_rate_pps.toFixed(2)),
      active_flows: 0,
      tcp_packets: 0,
      udp_packets: 0,
      icmp_packets: 0,
      other_packets: 0,
    },
    protocol_distribution: [
      { name: 'TCP', value: 0 },
      { name: 'UDP', value: 0 },
      { name: 'ICMP', value: 0 },
      { name: 'Other', value: 0 },
    ],
    history: liveState.history,
    flows: [],
    events: liveState.events,
    required_ml_features: [
      'flow_duration', 'fwd_packets', 'bwd_packets', 'total_bytes',
      'avg_packet_size', 'bytes_per_sec', 'packets_per_sec', 'protocol_code', 'iat_mean',
    ],
    updated_at: new Date().toISOString(),
  });

  // Unified FastAPI mode: ALL /api/* routes (including uploads & SSE) go strictly to FastAPI
  if (FASTAPI_URL) {
    app.get('/api/live/stream', (req, res) => {
      void proxySseToFastApi(req, res);
    });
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
      if (!getPythonCmd()) {
        res.status(200).json({
          status: 'degraded',
          engine: 'node-only',
          ml_backend: 'unavailable',
          python_available: false,
          active_dataset: null,
          models: [],
          note: 'Python 3 is not installed in this container. Configure NETRA_API_URL to point to a FastAPI + Scikit-learn backend or run locally with Python 3.11+.',
        });
        return;
      }
      try {
        res.json(await runPythonEngine('health'));
      } catch (e) { handleError(res, e); }
    });

    app.use('/api', (_req, res, next) => {
      if (!getPythonCmd()) {
        res.status(503).json({
          error:
            'Python 3 is not installed in this runtime container, so embedded ML/SQLite endpoints are unavailable. ' +
            'Set NETRA_API_URL to a running FastAPI backend or run locally with Python 3.11+.',
          backend_mode: 'node-only',
        });
        return;
      }
      next();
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

    // Live capture routes in embedded mode (honest /proc/net/dev OS counters + SSE)
    app.get('/api/live/interfaces', async (_req, res) => {
      try {
        const data = await runPythonEngine('live_interfaces');
        res.json({ ...data, active_status: liveState.status });
      } catch (e) { handleError(res, e); }
    });

    app.get('/api/live/status', (_req, res) => {
      res.json(buildEmbeddedSnapshot());
    });

    app.post('/api/live/start', async (req, res) => {
      const iface = String(req.body?.interface_name || '').trim();
      const mode = String(req.body?.mode || 'live_counters');
      const durationLimit = Math.max(10, Math.min(86400, Number(req.body?.duration_limit_sec || 300)));

      if (!iface) {
        res.status(400).json({ error: 'Select a network interface before starting capture.' });
        return;
      }
      if (mode === 'live_scapy') {
        res.status(403).json({
          error:
            'Raw Scapy packet capture is unavailable in the embedded preview engine (no Scapy/Npcap or raw socket privileges). ' +
            'Run the FastAPI backend locally as Administrator with Npcap installed (Windows) and `pip install scapy psutil`, ' +
            'or select "OS Interface Counters" mode to stream real kernel RX/TX deltas.',
        });
        return;
      }
      if (mode !== 'live_counters') {
        res.status(400).json({ error: 'Unsupported live capture mode.' });
        return;
      }
      if (liveState.status === 'running' && liveState.timer) {
        res.status(400).json({
          error: `A monitoring session (${liveState.session_id}) is already running on '${liveState.interface_name}'. Stop it before starting a new one.`,
        });
        return;
      }

      try {
        const sample = await runPythonEngine('live_counters_sample', { interface_name: iface });
        const info = (sample.interface || {}) as Record<string, unknown>;
        const rxB = Number(info.rx_bytes || 0);
        const txB = Number(info.tx_bytes || 0);
        const rxP = Number(info.rx_packets || 0);
        const txP = Number(info.tx_packets || 0);
        const ipv4 = typeof info.ipv4 === 'string' ? info.ipv4 : '';

        resetLiveMetrics();
        liveState.mode = 'live_counters';
        liveState.interface_name = iface;
        liveState.local_ips = ipv4 ? [ipv4] : [];
        liveState.duration_limit_sec = durationLimit;
        liveState.started_at = new Date().toISOString();
        liveState.stopped_at = null;
        liveState.last_error = null;
        liveState.status = 'running';
        liveState.baseRxBytes = rxB;
        liveState.baseTxBytes = txB;
        liveState.baseRxPackets = rxP;
        liveState.baseTxPackets = txP;
        liveState.prevRxBytes = 0;
        liveState.prevTxBytes = 0;
        liveState.prevPackets = 0;
        liveState.prevTsMs = Date.now();
        liveState.startedAtMs = Date.now();

        try {
          const started = await runPythonEngine('monitor_start', {
            interface_name: iface,
            duration_limit_sec: durationLimit,
            mode: 'live_counters',
          });
          liveState.session_id = String(started.session_id || `live_${crypto.randomBytes(4).toString('hex')}`);
        } catch {
          liveState.session_id = `live_${crypto.randomBytes(4).toString('hex')}`;
        }

        pushLiveEvent('info', `Started live OS counter streaming on ${iface} via /proc/net/dev (limit ${durationLimit}s).`);

        liveState.timer = setInterval(async () => {
          if (liveState.status !== 'running' || liveState.sampling) return;
          if ((Date.now() - liveState.startedAtMs) >= liveState.duration_limit_sec * 1000) {
            void stopEmbeddedLive(`Reached duration limit (${liveState.duration_limit_sec}s) on ${iface}.`);
            return;
          }
          liveState.sampling = true;
          try {
            const tick = await runPythonEngine('live_counters_sample', { interface_name: iface });
            const cur = (tick.interface || {}) as Record<string, unknown>;
            const relRxB = Math.max(0, Number(cur.rx_bytes || 0) - liveState.baseRxBytes);
            const relTxB = Math.max(0, Number(cur.tx_bytes || 0) - liveState.baseTxBytes);
            const relRxP = Math.max(0, Number(cur.rx_packets || 0) - liveState.baseRxPackets);
            const relTxP = Math.max(0, Number(cur.tx_packets || 0) - liveState.baseTxPackets);
            const relTotP = relRxP + relTxP;

            const nowMs = Date.now();
            const dtSec = Math.max(0.2, (nowMs - liveState.prevTsMs) / 1000);
            const dlBps = (Math.max(0, relRxB - liveState.prevRxBytes) * 8) / dtSec;
            const ulBps = (Math.max(0, relTxB - liveState.prevTxBytes) * 8) / dtSec;
            const pps = Math.max(0, relTotP - liveState.prevPackets) / dtSec;

            liveState.bytes_in = relRxB;
            liveState.bytes_out = relTxB;
            liveState.total_bytes = relRxB + relTxB;
            liveState.incoming_packets = relRxP;
            liveState.outgoing_packets = relTxP;
            liveState.total_packets = relTotP;
            liveState.download_bps = dlBps;
            liveState.upload_bps = ulBps;
            liveState.packet_rate_pps = pps;
            liveState.prevRxBytes = relRxB;
            liveState.prevTxBytes = relTxB;
            liveState.prevPackets = relTotP;
            liveState.prevTsMs = nowMs;

            liveState.history.push({
              timestamp: new Date().toISOString(),
              upload_kbps: Number((ulBps / 1000).toFixed(2)),
              download_kbps: Number((dlBps / 1000).toFixed(2)),
              packet_rate_pps: Number(pps.toFixed(2)),
              total_bytes: liveState.total_bytes,
              active_flows: 0,
              tcp_packets: 0,
              udp_packets: 0,
              icmp_packets: 0,
              other_packets: 0,
            });
            if (liveState.history.length > 120) {
              liveState.history.shift();
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Counter read failed.';
            liveState.last_error = msg;
            liveState.status = 'error';
            pushLiveEvent('error', msg);
            if (liveState.timer) {
              clearInterval(liveState.timer);
              liveState.timer = null;
            }
          } finally {
            liveState.sampling = false;
          }
        }, 1000);

        res.json(buildEmbeddedSnapshot());
      } catch (e) {
        handleError(res, e, 400);
      }
    });

    app.post('/api/live/stop', async (_req, res) => {
      await stopEmbeddedLive();
      res.json(buildEmbeddedSnapshot());
    });

    app.post('/api/live/clear', (_req, res) => {
      resetLiveMetrics();
      liveState.last_error = null;
      pushLiveEvent('info', 'Cleared live monitoring counters and chart history.');
      res.json(buildEmbeddedSnapshot());
    });

    app.get('/api/live/stream', (req, res) => {
      res.setHeader('Content-Type', 'text/event-stream');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.setHeader('Connection', 'keep-alive');
      res.setHeader('X-Accel-Buffering', 'no');
      res.flushHeaders?.();

      const sendSnapshot = () => {
        if (res.writableEnded || res.destroyed) return;
        res.write(`event: snapshot\ndata: ${JSON.stringify(buildEmbeddedSnapshot())}\n\n`);
      };
      sendSnapshot();
      const streamTimer = setInterval(sendSnapshot, 1000);
      req.on('close', () => {
        clearInterval(streamTimer);
        if (!res.writableEnded) res.end();
      });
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

  // Serve production static build on Cloud Run / NODE_ENV=production; use Vite middleware in dev
  const distPath = path.resolve(ROOT_DIR, 'dist');
  const distIndex = path.join(distPath, 'index.html');
  const isProduction =
    (process.env.NODE_ENV === 'production' || Boolean(process.env.K_SERVICE)) &&
    fs.existsSync(distIndex);

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distPath, { fallthrough: true }));
    app.get('*', (req, res) => {
      if (req.path.startsWith('/assets/')) {
        res.status(404).type('text/plain').send('Asset not found.');
        return;
      }
      if (!fs.existsSync(distIndex)) {
        res.status(503).setHeader('Retry-After', '2').type('text/plain').send('NETRA build in progress. Please retry in a moment.');
        return;
      }
      res.sendFile(distIndex, (err) => {
        if (err && !res.headersSent) {
          const code = (err as NodeJS.ErrnoException).code;
          if (code === 'ENOENT') {
            res.status(503).setHeader('Retry-After', '2').type('text/plain').send('NETRA build in progress. Please retry in a moment.');
            return;
          }
          res.status(500).type('text/plain').send('Failed to serve application page.');
        }
      });
    });
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`NETRA server listening on http://localhost:${PORT} (mode: ${isProduction ? 'production' : 'development'})`);
    if (FASTAPI_URL) {
      console.log(`Backend mode: FastAPI + Scikit-learn proxy (${FASTAPI_URL}) — all /api/* routes & uploads forwarded exclusively`);
    } else if (pythonCmd) {
      console.log(`Backend mode: Embedded Python ML engine via ${pythonCmd.label}`);
    } else {
      console.log('Backend mode: Node-only web server (Python 3 unavailable; set NETRA_API_URL for ML API)');
    }
  });

  const shutdown = (signal: string) => {
    console.log(`NETRA received ${signal}; closing HTTP server gracefully.`);
    if (liveState.timer) {
      clearInterval(liveState.timer);
      liveState.timer = null;
    }
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer().catch((err) => {
  console.error('Failed to start NETRA server:', err);
  process.exit(1);
});

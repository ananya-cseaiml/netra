"""Real Scapy + Psutil live network monitoring collector with thread-safe SSE snapshots.

Safety & honesty guarantees:
- Header/metadata ONLY (Scapy runs with store=False; packet payloads are never read or retained).
- Never fabricates or simulates packets. If Scapy, Npcap, or raw socket privileges are unavailable,
  surfaces an explicit error instead of returning fake traffic.
- Explicit user Start required; prevents duplicate capture sessions; cleans up threads on Stop.
- Connects live flows to the existing Scikit-learn Joblib models ONLY when all 9 compatible flow
  features are genuinely available from observed packets.
"""
from __future__ import annotations

import ipaddress
import platform
import socket
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

try:
    import psutil  # type: ignore
    PSUTIL_AVAILABLE = True
    PSUTIL_ERROR: Optional[str] = None
except Exception as exc:
    psutil = None  # type: ignore
    PSUTIL_AVAILABLE = False
    PSUTIL_ERROR = str(exc)

try:
    from scapy.all import ICMP, ICMPv6EchoReply, ICMPv6EchoRequest, IP, IPv6, TCP, UDP, sniff  # type: ignore
    SCAPY_AVAILABLE = True
    SCAPY_ERROR: Optional[str] = None
except Exception as exc:
    ICMP = ICMPv6EchoReply = ICMPv6EchoRequest = IP = IPv6 = TCP = UDP = sniff = None  # type: ignore
    SCAPY_AVAILABLE = False
    SCAPY_ERROR = str(exc)

REQUIRED_FLOW_FEATURES = [
    "flow_duration",
    "fwd_packets",
    "bwd_packets",
    "total_bytes",
    "avg_packet_size",
    "bytes_per_sec",
    "packets_per_sec",
    "protocol_code",
    "iat_mean",
]

PROTO_CODE_MAP = {
    "TCP": 1,
    "UDP": 2,
    "ICMP": 3,
    "ICMPV6": 3,
    "HTTP": 4,
    "HTTPS": 5,
    "DNS": 6,
    "SSH": 7,
    "FTP": 8,
    "TLS": 9,
    "OTHER": 10,
}

PORT_SERVICE_MAP = {
    20: "FTP",
    21: "FTP",
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    443: "TLS",
    8080: "HTTP",
    8443: "TLS",
}

MAX_ACTIVE_FLOWS = 500
HISTORY_MAX_POINTS = 120
EVENTS_MAX_ITEMS = 60
FLOW_IDLE_TIMEOUT_SEC = 120.0


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _friendly_capture_error(exc: Exception, interface_name: str) -> str:
    raw = str(exc)
    low = raw.lower()
    is_win = platform.system().lower() == "windows"
    if "permission" in low or "operation not permitted" in low or "access is denied" in low:
        if is_win:
            return (
                f"Permission denied while opening '{interface_name}'. "
                "Run PowerShell / FastAPI backend as Administrator and ensure Npcap is installed "
                "in WinPcap API-compatible mode (https://npcap.com/)."
            )
        return (
            f"Permission denied while opening '{interface_name}'. "
            "Raw packet capture requires root or CAP_NET_RAW/CAP_NET_ADMIN privileges on Linux/macOS "
            "(e.g., sudo or setcap cap_net_raw,cap_net_admin=eip)."
        )
    if "wpcap" in low or "npcap" in low or "libpcap" in low or "winpcap" in low:
        return (
            f"Packet capture driver unavailable for '{interface_name}' ({raw}). "
            "On Windows, install Npcap from https://npcap.com/ with 'WinPcap API-compatible Mode' checked, "
            "then restart the backend as Administrator."
        )
    if "no such device" in low or "not found" in low or "cannot open" in low:
        return (
            f"Network interface '{interface_name}' could not be opened by Scapy ({raw}). "
            "Refresh the interface list and select an active adapter."
        )
    return f"Scapy live capture failed on '{interface_name}': {raw}"


def _is_multicast_or_broadcast(ip_str: str) -> bool:
    if ip_str in ("255.255.255.255", "0.0.0.0"):
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
        return bool(addr.is_multicast)
    except ValueError:
        return False


def _infer_protocol_label(transport: str, src_port: int, dst_port: int) -> str:
    if transport in ("ICMP", "ICMPV6", "OTHER"):
        return "ICMP" if transport.startswith("ICMP") else "OTHER"
    if dst_port in PORT_SERVICE_MAP:
        return PORT_SERVICE_MAP[dst_port]
    if src_port in PORT_SERVICE_MAP:
        return PORT_SERVICE_MAP[src_port]
    return transport


def list_interfaces_detailed() -> List[Dict[str, Any]]:
    """Return host network interfaces with status, IP, MAC, speed, MTU, and RX/TX counters."""
    results: List[Dict[str, Any]] = []
    if PSUTIL_AVAILABLE and psutil is not None:
        io_map = psutil.net_io_counters(pernic=True) or {}
        addr_map = psutil.net_if_addrs() or {}
        stat_map = psutil.net_if_stats() or {}
        all_names = sorted(set(io_map.keys()) | set(addr_map.keys()) | set(stat_map.keys()))
        af_link = getattr(psutil, "AF_LINK", None)
        af_packet = getattr(socket, "AF_PACKET", None)

        for name in all_names:
            io = io_map.get(name)
            st = stat_map.get(name)
            ipv4: Optional[str] = None
            ipv6: Optional[str] = None
            mac: Optional[str] = None
            for addr in addr_map.get(name, []):
                fam = addr.family
                val = (addr.address or "").strip()
                if not val:
                    continue
                if fam == socket.AF_INET and not ipv4:
                    ipv4 = val
                elif fam == socket.AF_INET6 and not ipv6:
                    ipv6 = val.split("%", 1)[0]
                elif (af_link is not None and fam == af_link) or (af_packet is not None and fam == af_packet):
                    if not mac and val != "00:00:00:00:00:00":
                        mac = val.replace("-", ":").upper()

            status = "unknown"
            speed_mbps: Optional[int] = None
            mtu: Optional[int] = None
            if st is not None:
                status = "up" if bool(st.isup) else "down"
                speed_mbps = int(st.speed) if int(st.speed or 0) > 0 else None
                mtu = int(st.mtu) if int(st.mtu or 0) > 0 else None

            if SCAPY_AVAILABLE:
                note = "Scapy available. Raw packet capture requires Npcap + Administrator (Windows) or root/CAP_NET_RAW (Linux)."
            else:
                note = f"Scapy unavailable ({SCAPY_ERROR or 'not installed'}). OS interface counters remain available via psutil."

            results.append({
                "name": name,
                "status": status,
                "speed_mbps": speed_mbps,
                "mtu": mtu,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "mac_address": mac,
                "rx_bytes": int(io.bytes_recv) if io else 0,
                "tx_bytes": int(io.bytes_sent) if io else 0,
                "rx_packets": int(io.packets_recv) if io else 0,
                "tx_packets": int(io.packets_sent) if io else 0,
                "rx_errors": int(io.errin) if io else 0,
                "tx_errors": int(io.errout) if io else 0,
                "supports_raw_capture": SCAPY_AVAILABLE,
                "scapy_available": SCAPY_AVAILABLE,
                "capture_note": note,
                "source": "psutil",
            })
        return results

    # Fallback: read Linux /proc/net/dev + /sys/class/net without psutil
    proc_path = Path("/proc/net/dev")
    if proc_path.exists():
        lines = proc_path.read_text(encoding="utf-8", errors="ignore").splitlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            name = name.strip()
            parts = rest.split()
            if len(parts) < 16:
                continue
            sys_dir = Path("/sys/class/net") / name
            status = "unknown"
            mac = None
            mtu = None
            speed_mbps = None
            if sys_dir.exists():
                try:
                    raw_state = (sys_dir / "operstate").read_text(encoding="utf-8").strip().lower()
                    status = raw_state if raw_state in ("up", "down") else "unknown"
                except Exception:
                    pass
                try:
                    raw_mac = (sys_dir / "address").read_text(encoding="utf-8").strip().upper()
                    if raw_mac and raw_mac != "00:00:00:00:00:00":
                        mac = raw_mac
                except Exception:
                    pass
                try:
                    raw_mtu = int((sys_dir / "mtu").read_text(encoding="utf-8").strip())
                    if raw_mtu > 0:
                        mtu = raw_mtu
                except Exception:
                    pass
                try:
                    raw_spd = int((sys_dir / "speed").read_text(encoding="utf-8").strip())
                    if raw_spd > 0:
                        speed_mbps = raw_spd
                except Exception:
                    pass
            results.append({
                "name": name,
                "status": status,
                "speed_mbps": speed_mbps,
                "mtu": mtu,
                "ipv4": None,
                "ipv6": None,
                "mac_address": mac,
                "rx_bytes": int(parts[0]),
                "rx_packets": int(parts[1]),
                "rx_errors": int(parts[2]),
                "tx_bytes": int(parts[8]),
                "tx_packets": int(parts[9]),
                "tx_errors": int(parts[10]),
                "supports_raw_capture": False,
                "scapy_available": SCAPY_AVAILABLE,
                "capture_note": f"psutil not installed ({PSUTIL_ERROR or 'missing'}); reading Linux /proc/net/dev counters.",
                "source": "/proc/net/dev",
            })
    return results


def list_interfaces() -> List[Dict[str, Any]]:
    """Backward-compatible wrapper returning detailed interfaces."""
    return list_interfaces_detailed()


def _get_interface_local_ips(interface_name: str) -> Set[str]:
    ips: Set[str] = set()
    if PSUTIL_AVAILABLE and psutil is not None:
        for addr in (psutil.net_if_addrs() or {}).get(interface_name, []):
            if addr.family in (socket.AF_INET, socket.AF_INET6) and addr.address:
                ips.add(addr.address.split("%", 1)[0])
    return ips


class _FlowEntry:
    __slots__ = (
        "key",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "transport",
        "protocol_label",
        "direction",
        "fwd_packets",
        "bwd_packets",
        "packet_count",
        "bytes_in",
        "bytes_out",
        "total_bytes",
        "first_seen",
        "last_seen",
        "iat_sum",
        "iat_count",
        "ml_status",
        "missing_features",
        "predicted_category",
        "category_probs",
        "anomaly_score",
        "risk_score",
        "risk_level",
        "ml_note",
    )

    def __init__(
        self,
        key: Tuple[str, str, int, int, str],
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        transport: str,
        protocol_label: str,
        direction: str,
        length: int,
        ts: float,
    ) -> None:
        self.key = key
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.transport = transport
        self.protocol_label = protocol_label
        self.direction = direction
        self.fwd_packets = 1 if direction == "outgoing" else 0
        self.bwd_packets = 1 if direction == "incoming" else 0
        if self.fwd_packets == 0 and self.bwd_packets == 0:
            self.fwd_packets = 1
        self.packet_count = 1
        self.bytes_in = length if direction == "incoming" else 0
        self.bytes_out = length if direction == "outgoing" else 0
        self.total_bytes = length
        self.first_seen = ts
        self.last_seen = ts
        self.iat_sum = 0.0
        self.iat_count = 0
        self.ml_status = "incomplete_features"
        self.missing_features: List[str] = ["iat_mean", "flow_duration"]
        self.predicted_category: Optional[str] = None
        self.category_probs: Dict[str, float] = {}
        self.anomaly_score: Optional[float] = None
        self.risk_score: Optional[float] = None
        self.risk_level: Optional[str] = None
        self.ml_note = "Need at least 2 packets with positive duration to compute inter-arrival time and throughput."

    def update(self, direction: str, length: int, ts: float) -> None:
        if ts >= self.last_seen:
            self.iat_sum += (ts - self.last_seen) * 1000.0
            self.iat_count += 1
            self.last_seen = ts
        elif ts < self.first_seen:
            self.first_seen = ts
        self.packet_count += 1
        if direction == "outgoing":
            self.fwd_packets += 1
            self.bytes_out += length
        elif direction == "incoming":
            self.bwd_packets += 1
            self.bytes_in += length
        else:
            self.fwd_packets += 1
        self.total_bytes += length

    def to_feature_check(self) -> Tuple[Optional[List[float]], List[str]]:
        duration = max(0.0, self.last_seen - self.first_seen)
        missing: List[str] = []
        if duration <= 0.0:
            missing.append("flow_duration")
        if self.packet_count < 2 or self.iat_count == 0:
            missing.append("iat_mean")
        if self.total_bytes <= 0:
            missing.append("total_bytes")
        if self.fwd_packets <= 0 and self.bwd_packets <= 0:
            missing.append("fwd_packets")
        if missing:
            return None, missing

        avg_pkt = self.total_bytes / max(1, self.packet_count)
        bps = self.total_bytes / duration
        pps = self.packet_count / duration
        iat_mean = self.iat_sum / max(1, self.iat_count)
        proto_code = float(PROTO_CODE_MAP.get(self.protocol_label.upper(), 10))
        fwd_eff = float(max(1, self.fwd_packets))
        bwd_eff = float(max(0, self.bwd_packets))
        feats = [
            duration,
            fwd_eff,
            bwd_eff,
            float(self.total_bytes),
            float(avg_pkt),
            float(bps),
            float(pps),
            proto_code,
            float(iat_mean),
        ]
        return feats, []

    def to_dict(self) -> Dict[str, Any]:
        duration = max(0.0, self.last_seen - self.first_seen)
        bps = (self.total_bytes / duration) if duration > 0 else 0.0
        pps = (self.packet_count / duration) if duration > 0 else 0.0
        avg_pkt = self.total_bytes / max(1, self.packet_count)
        iat_mean = (self.iat_sum / self.iat_count) if self.iat_count > 0 else 0.0
        flow_id = f"{self.src_ip}:{self.src_port}-{self.dst_ip}:{self.dst_port}-{self.transport}"
        return {
            "id": flow_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol_label,
            "transport": self.transport,
            "direction": self.direction,
            "packet_count": self.packet_count,
            "fwd_packets": self.fwd_packets,
            "bwd_packets": self.bwd_packets,
            "bytes_in": self.bytes_in,
            "bytes_out": self.bytes_out,
            "total_bytes": self.total_bytes,
            "flow_duration": round(duration, 4),
            "avg_packet_size": round(avg_pkt, 2),
            "bytes_per_sec": round(bps, 2),
            "packets_per_sec": round(pps, 2),
            "iat_mean": round(iat_mean, 3),
            "first_seen": datetime.fromtimestamp(self.first_seen, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            "last_seen": datetime.fromtimestamp(self.last_seen, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
            "ml_status": self.ml_status,
            "missing_features": self.missing_features,
            "predicted_category": self.predicted_category,
            "category_probs": self.category_probs,
            "anomaly_score": self.anomaly_score,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "ml_note": self.ml_note,
        }


class LiveCaptureManager:
    """Thread-safe singleton managing at most ONE live capture session."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._status = "stopped"  # stopped | running | error
        self._mode = "live_scapy"  # live_scapy | live_counters
        self._session_id: Optional[str] = None
        self._interface_name: Optional[str] = None
        self._local_ips: Set[str] = set()
        self._started_at: Optional[str] = None
        self._stopped_at: Optional[str] = None
        self._duration_limit_sec = 300
        self._last_error: Optional[str] = None
        self._total_packets = 0
        self._incoming_packets = 0
        self._outgoing_packets = 0
        self._total_bytes = 0
        self._bytes_in = 0
        self._bytes_out = 0
        self._tcp_packets = 0
        self._udp_packets = 0
        self._icmp_packets = 0
        self._other_packets = 0
        self._upload_bps = 0.0
        self._download_bps = 0.0
        self._packet_rate_pps = 0.0
        self._flows: Dict[Tuple[str, str, int, int, str], _FlowEntry] = {}
        self._history: Deque[Dict[str, Any]] = deque(maxlen=HISTORY_MAX_POINTS)
        self._events: Deque[Dict[str, Any]] = deque(maxlen=EVENTS_MAX_ITEMS)
        # Delta tracking
        self._prev_sample_ts = 0.0
        self._prev_bytes_in = 0
        self._prev_bytes_out = 0
        self._prev_packets = 0
        self._base_rx_bytes = 0
        self._base_tx_bytes = 0
        self._base_rx_packets = 0
        self._base_tx_packets = 0

    def _add_event(self, level: str, message: str) -> None:
        self._events.appendleft({
            "id": uuid.uuid4().hex[:8],
            "timestamp": _utc_now_iso(),
            "level": level,
            "message": message,
        })

    def _reset_metrics_unlocked(self) -> None:
        self._total_packets = 0
        self._incoming_packets = 0
        self._outgoing_packets = 0
        self._total_bytes = 0
        self._bytes_in = 0
        self._bytes_out = 0
        self._tcp_packets = 0
        self._udp_packets = 0
        self._icmp_packets = 0
        self._other_packets = 0
        self._upload_bps = 0.0
        self._download_bps = 0.0
        self._packet_rate_pps = 0.0
        self._flows.clear()
        self._history.clear()
        self._events.clear()
        self._prev_sample_ts = time.monotonic()
        self._prev_bytes_in = 0
        self._prev_bytes_out = 0
        self._prev_packets = 0

    def _persist_session_start(self, sid: str, iface: str, mode: str, duration_limit_sec: int, note: str) -> None:
        try:
            import netra_engine
            with netra_engine.db_conn() as conn:
                conn.execute(
                    "INSERT INTO monitoring_sessions(id, interface_name, mode, status, started_at, duration_limit_sec, notes) VALUES (?,?,?,?,?,?,?)",
                    (sid, iface, mode, "running", _utc_now_iso(), duration_limit_sec, note),
                )
                conn.commit()
        except Exception:
            pass

    def _persist_session_stop(self, sid: Optional[str], status: str, pkts: int, flows_n: int, b_in: int, b_out: int, note: str) -> None:
        if not sid:
            return
        try:
            import netra_engine
            with netra_engine.db_conn() as conn:
                conn.execute(
                    "UPDATE monitoring_sessions SET status=?, stopped_at=?, packets_captured=?, flows_generated=?, bytes_in=?, bytes_out=?, notes=? WHERE id=?",
                    (status, _utc_now_iso(), pkts, flows_n, b_in, b_out, note, sid),
                )
                netra_engine.log_analysis_event(
                    conn,
                    "live_monitoring",
                    None,
                    f"Live session {sid} ({status}): {pkts} packets, {flows_n} flows",
                    {"status": status, "packets": pkts, "flows": flows_n},
                )
                conn.commit()
        except Exception:
            pass

    def start(self, interface_name: str, mode: str = "live_scapy", duration_limit_sec: int = 300) -> Dict[str, Any]:
        clean_iface = (interface_name or "").strip()
        if not clean_iface:
            raise ValueError("Select a network interface before starting capture.")
        if mode not in ("live_scapy", "live_counters"):
            raise ValueError("Live capture mode must be 'live_scapy' or 'live_counters'.")
        limit = max(10, min(86400, int(duration_limit_sec)))

        if mode == "live_scapy" and not SCAPY_AVAILABLE:
            is_win = platform.system().lower() == "windows"
            msg = (
                "Scapy is not installed or unavailable in this backend environment. "
                + (
                    "On Windows, install Npcap (WinPcap API-compatible mode), run `pip install scapy psutil`, "
                    "and start the FastAPI backend as Administrator. You can also switch to OS Interface Counters mode."
                    if is_win
                    else "Install `scapy` and `psutil` and grant CAP_NET_RAW/root privileges, or switch to OS Interface Counters mode."
                )
            )
            raise RuntimeError(msg)

        if mode == "live_counters" and not PSUTIL_AVAILABLE and not Path("/proc/net/dev").exists():
            raise RuntimeError("Neither psutil nor /proc/net/dev is available to read OS interface counters.")

        available = {i["name"] for i in list_interfaces_detailed()}
        if available and clean_iface not in available:
            raise ValueError(f"Interface '{clean_iface}' was not found on this host.")

        with self._lock:
            if self._status == "running" and self._thread and self._thread.is_alive():
                raise ValueError(
                    f"A capture session ({self._session_id}) is already running on '{self._interface_name}'. "
                    "Stop the active session before starting a new one."
                )
            self._stop_event.clear()
            self._reset_metrics_unlocked()
            self._mode = mode
            self._interface_name = clean_iface
            self._local_ips = _get_interface_local_ips(clean_iface)
            self._duration_limit_sec = limit
            self._session_id = f"live_{uuid.uuid4().hex[:8]}"
            self._started_at = _utc_now_iso()
            self._stopped_at = None
            self._last_error = None
            self._status = "running"

            if mode == "live_counters":
                iface_info = next((i for i in list_interfaces_detailed() if i["name"] == clean_iface), None)
                self._base_rx_bytes = int(iface_info["rx_bytes"]) if iface_info else 0
                self._base_tx_bytes = int(iface_info["tx_bytes"]) if iface_info else 0
                self._base_rx_packets = int(iface_info["rx_packets"]) if iface_info else 0
                self._base_tx_packets = int(iface_info["tx_packets"]) if iface_info else 0

            sid = self._session_id
            note = (
                "Live Scapy header-only packet capture (store=False, no payloads retained)."
                if mode == "live_scapy"
                else "Real OS interface counter deltas (no packet-level headers)."
            )
            self._add_event("info", f"Started {mode} on {clean_iface} (limit {limit}s)")

        self._persist_session_start(sid, clean_iface, mode, limit, note)

        if mode == "live_scapy":
            t = threading.Thread(target=self._run_scapy_worker, args=(sid, clean_iface, limit), daemon=True, name=f"netra-scapy-{sid}")
        else:
            t = threading.Thread(target=self._run_counters_worker, args=(sid, clean_iface, limit), daemon=True, name=f"netra-counters-{sid}")
        with self._lock:
            self._thread = t
        t.start()
        return self.snapshot()

    def _run_scapy_worker(self, sid: str, iface: str, limit: int) -> None:
        started_mono = time.monotonic()

        def handle_packet(pkt: Any) -> None:
            if self._stop_event.is_set():
                return
            try:
                src_ip = None
                dst_ip = None
                if IP is not None and IP in pkt:
                    src_ip = str(pkt[IP].src)
                    dst_ip = str(pkt[IP].dst)
                elif IPv6 is not None and IPv6 in pkt:
                    src_ip = str(pkt[IPv6].src)
                    dst_ip = str(pkt[IPv6].dst)
                if not src_ip or not dst_ip:
                    return

                src_port = 0
                dst_port = 0
                transport = "OTHER"
                if TCP is not None and TCP in pkt:
                    transport = "TCP"
                    src_port = int(pkt[TCP].sport)
                    dst_port = int(pkt[TCP].dport)
                elif UDP is not None and UDP in pkt:
                    transport = "UDP"
                    src_port = int(pkt[UDP].sport)
                    dst_port = int(pkt[UDP].dport)
                elif ICMP is not None and ICMP in pkt:
                    transport = "ICMP"
                elif (ICMPv6EchoRequest is not None and ICMPv6EchoRequest in pkt) or (
                    ICMPv6EchoReply is not None and ICMPv6EchoReply in pkt
                ):
                    transport = "ICMPV6"

                length = int(len(pkt))
                ts = float(getattr(pkt, "time", time.time()))
                proto_label = _infer_protocol_label(transport, src_port, dst_port)

                with self._lock:
                    if src_ip in self._local_ips:
                        direction = "outgoing"
                    elif dst_ip in self._local_ips or _is_multicast_or_broadcast(dst_ip):
                        direction = "incoming"
                    else:
                        direction = "unknown"

                    self._total_packets += 1
                    self._total_bytes += length
                    if direction == "outgoing":
                        self._outgoing_packets += 1
                        self._bytes_out += length
                    elif direction == "incoming":
                        self._incoming_packets += 1
                        self._bytes_in += length

                    if transport == "TCP":
                        self._tcp_packets += 1
                    elif transport == "UDP":
                        self._udp_packets += 1
                    elif transport.startswith("ICMP"):
                        self._icmp_packets += 1
                    else:
                        self._other_packets += 1

                    # Bidirectional canonical 5-tuple grouping
                    if (src_ip, src_port) <= (dst_ip, dst_port):
                        key = (src_ip, dst_ip, src_port, dst_port, transport)
                    else:
                        key = (dst_ip, src_ip, dst_port, src_port, transport)

                    entry = self._flows.get(key)
                    if entry is None:
                        if len(self._flows) >= MAX_ACTIVE_FLOWS:
                            oldest_key = min(self._flows, key=lambda k: self._flows[k].last_seen)
                            self._flows.pop(oldest_key, None)
                        entry = _FlowEntry(key, src_ip, dst_ip, src_port, dst_port, transport, proto_label, direction, length, ts)
                        self._flows[key] = entry
                    else:
                        entry.update(direction, length, ts)
            except Exception:
                return

        def should_stop(_pkt: Any) -> bool:
            return self._stop_event.is_set() or (time.monotonic() - started_mono) >= limit

        # Background sampler thread inside worker cadence
        sampler = threading.Thread(target=self._sample_loop, args=(sid, limit), daemon=True)
        sampler.start()

        try:
            sniff(
                iface=iface,
                prn=handle_packet,
                store=False,
                stop_filter=should_stop,
                timeout=limit,
            )
            final_status = "stopped"
            final_note = "Capture stopped cleanly."
        except Exception as exc:
            err_msg = _friendly_capture_error(exc, iface)
            with self._lock:
                self._status = "error"
                self._last_error = err_msg
                self._stopped_at = _utc_now_iso()
                self._add_event("error", err_msg)
            final_status = "error"
            final_note = err_msg
        finally:
            self._stop_event.set()
            with self._lock:
                if self._status == "running":
                    self._status = "stopped"
                    self._stopped_at = _utc_now_iso()
                    self._add_event("info", f"Stopped live capture on {iface}.")
                pkts = self._total_packets
                fn = len(self._flows)
                bi = self._bytes_in
                bo = self._bytes_out
            self._persist_session_stop(sid, final_status, pkts, fn, bi, bo, final_note)

    def _run_counters_worker(self, sid: str, iface: str, limit: int) -> None:
        started_mono = time.monotonic()
        try:
            while not self._stop_event.is_set() and (time.monotonic() - started_mono) < limit:
                info = next((i for i in list_interfaces_detailed() if i["name"] == iface), None)
                if info is not None:
                    with self._lock:
                        rx_b = max(0, int(info["rx_bytes"]) - self._base_rx_bytes)
                        tx_b = max(0, int(info["tx_bytes"]) - self._base_tx_bytes)
                        rx_p = max(0, int(info["rx_packets"]) - self._base_rx_packets)
                        tx_p = max(0, int(info["tx_packets"]) - self._base_tx_packets)
                        self._bytes_in = rx_b
                        self._bytes_out = tx_b
                        self._total_bytes = rx_b + tx_b
                        self._incoming_packets = rx_p
                        self._outgoing_packets = tx_p
                        self._total_packets = rx_p + tx_p
                        self._record_history_point_unlocked()
                self._stop_event.wait(1.0)
        finally:
            with self._lock:
                if self._status == "running":
                    self._status = "stopped"
                    self._stopped_at = _utc_now_iso()
                    self._add_event("info", f"Stopped OS counter monitoring on {iface}.")
                pkts = self._total_packets
                bi = self._bytes_in
                bo = self._bytes_out
            self._persist_session_stop(sid, "stopped", pkts, 0, bi, bo, "OS interface counter session completed.")

    def _sample_loop(self, sid: str, limit: int) -> None:
        started_mono = time.monotonic()
        ticks = 0
        while not self._stop_event.is_set() and (time.monotonic() - started_mono) < limit:
            self._stop_event.wait(1.0)
            if self._stop_event.is_set():
                break
            ticks += 1
            with self._lock:
                if self._session_id != sid:
                    break
                # Evict stale idle flows cleanly
                cutoff = time.time() - FLOW_IDLE_TIMEOUT_SEC
                stale = [k for k, v in self._flows.items() if v.last_seen < cutoff]
                for k in stale:
                    self._flows.pop(k, None)
                self._record_history_point_unlocked()
            if ticks % 3 == 0:
                self._score_complete_flows_with_ml()

    def _record_history_point_unlocked(self) -> None:
        now_mono = time.monotonic()
        dt = max(0.2, now_mono - self._prev_sample_ts)
        db_in = max(0, self._bytes_in - self._prev_bytes_in)
        db_out = max(0, self._bytes_out - self._prev_bytes_out)
        dpkts = max(0, self._total_packets - self._prev_packets)
        self._download_bps = (db_in * 8.0) / dt
        self._upload_bps = (db_out * 8.0) / dt
        self._packet_rate_pps = dpkts / dt
        self._prev_sample_ts = now_mono
        self._prev_bytes_in = self._bytes_in
        self._prev_bytes_out = self._bytes_out
        self._prev_packets = self._total_packets

        self._history.append({
            "timestamp": _utc_now_iso(),
            "upload_kbps": round(self._upload_bps / 1000.0, 2),
            "download_kbps": round(self._download_bps / 1000.0, 2),
            "packet_rate_pps": round(self._packet_rate_pps, 2),
            "total_bytes": self._total_bytes,
            "active_flows": len(self._flows),
            "tcp_packets": self._tcp_packets,
            "udp_packets": self._udp_packets,
            "icmp_packets": self._icmp_packets,
            "other_packets": self._other_packets,
        })

    def _score_complete_flows_with_ml(self) -> None:
        """Score ONLY flows that genuinely have all 9 compatible ML features."""
        try:
            from app.ml.classification import ARTIFACT_PATH as CLF_PATH, predict_single_flow
            from app.ml.anomaly_detection import ARTIFACT_PATH as ISO_PATH
            clf_ready = CLF_PATH.exists()
            iso_bundle = None
            if ISO_PATH.exists():
                import joblib
                iso_bundle = joblib.load(ISO_PATH)
        except Exception:
            return

        with self._lock:
            candidates = list(self._flows.values())[:100]

        for entry in candidates:
            feats, missing = entry.to_feature_check()
            if feats is None:
                entry.ml_status = "incomplete_features"
                entry.missing_features = missing
                entry.ml_note = f"Missing required flow features: {', '.join(missing)}."
                continue

            entry.missing_features = []
            scored_any = False
            if clf_ready:
                try:
                    res = predict_single_flow(feats)
                    entry.predicted_category = res.get("predicted_category")
                    entry.category_probs = res.get("probabilities", {})
                    scored_any = True
                except Exception:
                    pass
            if iso_bundle is not None:
                try:
                    import numpy as np
                    pipe = iso_bundle["pipeline"]
                    raw = float(pipe.decision_function(np.array([feats], dtype=float))[0])
                    lo = float(iso_bundle.get("min_score", -0.25))
                    hi = float(iso_bundle.get("max_score", 0.25))
                    norm = max(0.0, min(1.0, (hi - raw) / max(1e-6, hi - lo)))
                    entry.anomaly_score = round(norm, 4)
                    entry.risk_level = "High Risk" if norm >= 0.78 else ("Medium Risk" if norm >= 0.58 else "Low Risk")
                    entry.risk_score = round(norm * 100.0, 1)
                    scored_any = True
                except Exception:
                    pass
            if scored_any:
                entry.ml_status = "scored"
                entry.ml_note = "Scored by trained Scikit-learn Joblib pipeline. Anomaly score indicates statistical deviation only."
            else:
                entry.ml_status = "model_not_trained"
                entry.ml_note = "All 9 features present, but trained Joblib models are not available yet. Train models in ML Model Laboratory."

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            t = self._thread
            was_running = self._status == "running"
            self._stop_event.set()
            if was_running:
                self._status = "stopped"
                self._stopped_at = _utc_now_iso()
                self._add_event("info", f"Stop requested for {self._interface_name or 'active interface'}.")
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=3.0)
        return self.snapshot()

    def clear(self) -> Dict[str, Any]:
        with self._lock:
            self._reset_metrics_unlocked()
            self._last_error = None
            self._add_event("info", "Cleared live capture counters, flow table, and chart history.")
        return self.snapshot()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            flows_list = sorted(
                (f.to_dict() for f in self._flows.values()),
                key=lambda x: x["last_seen"],
                reverse=True,
            )[:250]
            proto_dist = [
                {"name": "TCP", "value": self._tcp_packets},
                {"name": "UDP", "value": self._udp_packets},
                {"name": "ICMP", "value": self._icmp_packets},
                {"name": "Other", "value": self._other_packets},
            ]
            direction_method = (
                "Packet direction is determined by comparing IPv4/IPv6 src_ip and dst_ip against the selected interface's "
                "assigned local addresses (src matches local IP -> Outgoing; dst matches local IP or multicast/broadcast -> Incoming; "
                "otherwise Unknown/Transit)."
                if self._mode == "live_scapy"
                else "Direction comes directly from OS kernel RX (Incoming/Download) and TX (Outgoing/Upload) interface byte/packet counters."
            )
            return {
                "status": self._status,
                "mode": self._mode,
                "session_id": self._session_id,
                "interface_name": self._interface_name,
                "local_ips": sorted(self._local_ips),
                "started_at": self._started_at,
                "stopped_at": self._stopped_at,
                "duration_limit_sec": self._duration_limit_sec,
                "scapy_available": SCAPY_AVAILABLE,
                "psutil_available": PSUTIL_AVAILABLE,
                "supports_raw_capture": SCAPY_AVAILABLE,
                "last_error": self._last_error,
                "direction_method": direction_method,
                "stats": {
                    "total_packets": self._total_packets,
                    "incoming_packets": self._incoming_packets,
                    "outgoing_packets": self._outgoing_packets,
                    "total_bytes": self._total_bytes,
                    "bytes_in": self._bytes_in,
                    "bytes_out": self._bytes_out,
                    "upload_bps": round(self._upload_bps, 2),
                    "download_bps": round(self._download_bps, 2),
                    "upload_kbps": round(self._upload_bps / 1000.0, 2),
                    "download_kbps": round(self._download_bps / 1000.0, 2),
                    "packet_rate_pps": round(self._packet_rate_pps, 2),
                    "active_flows": len(self._flows),
                    "tcp_packets": self._tcp_packets,
                    "udp_packets": self._udp_packets,
                    "icmp_packets": self._icmp_packets,
                    "other_packets": self._other_packets,
                },
                "protocol_distribution": proto_dist,
                "history": list(self._history),
                "flows": flows_list,
                "events": list(self._events),
                "required_ml_features": REQUIRED_FLOW_FEATURES,
                "updated_at": _utc_now_iso(),
            }


live_manager = LiveCaptureManager()


def capture_metadata_only(interface_name: str, count: int = 50, timeout: int = 5) -> List[Dict[str, Any]]:
    """Captures header metadata ONLY (never retains packet payloads)."""
    if not SCAPY_AVAILABLE or sniff is None:
        raise RuntimeError("Scapy is not installed or unavailable; switch to offline CSV/PCAP analysis mode.")
    records: List[Dict[str, Any]] = []

    def handle_pkt(pkt: Any) -> None:
        if IP is None or IP not in pkt:
            return
        proto = "TCP" if (TCP is not None and TCP in pkt) else ("UDP" if (UDP is not None and UDP in pkt) else "OTHER")
        sport = int(pkt[TCP].sport) if (TCP is not None and TCP in pkt) else (int(pkt[UDP].sport) if (UDP is not None and UDP in pkt) else 0)
        dport = int(pkt[TCP].dport) if (TCP is not None and TCP in pkt) else (int(pkt[UDP].dport) if (UDP is not None and UDP in pkt) else 0)
        records.append({
            "src_ip": pkt[IP].src,
            "dst_ip": pkt[IP].dst,
            "src_port": sport,
            "dst_port": dport,
            "protocol": proto,
            "length": int(len(pkt)),
            "timestamp": float(pkt.time),
        })

    sniff(iface=interface_name, prn=handle_pkt, count=count, timeout=timeout, store=False)
    return records

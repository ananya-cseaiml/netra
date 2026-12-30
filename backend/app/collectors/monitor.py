"""Scapy + Psutil live network monitoring collector with safe offline fallback."""
from typing import Any, Dict, List
import psutil

try:
    from scapy.all import IP, TCP, UDP, sniff  # type: ignore
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


def list_interfaces() -> List[Dict[str, Any]]:
    stats = psutil.net_io_counters(pernic=True)
    results = []
    for name, io in stats.items():
        results.append({
            "name": name,
            "rx_bytes": int(io.bytes_recv),
            "tx_bytes": int(io.bytes_sent),
            "rx_packets": int(io.packets_recv),
            "tx_packets": int(io.packets_sent),
            "rx_errors": int(io.errin),
            "tx_errors": int(io.errout),
            "supports_raw_capture": SCAPY_AVAILABLE,
            "source": "psutil",
        })
    return results


def capture_metadata_only(interface_name: str, count: int = 50, timeout: int = 5) -> List[Dict[str, Any]]:
    """Captures header metadata ONLY (never retains packet payloads). Requires Npcap/admin on Windows or root/CAP_NET_RAW on Linux."""
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy is not installed or unavailable; switch to offline CSV/PCAP analysis mode.")
    records: List[Dict[str, Any]] = []

    def handle_pkt(pkt):
        if IP not in pkt:
            return
        proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
        sport = int(pkt[TCP].sport) if TCP in pkt else (int(pkt[UDP].sport) if UDP in pkt else 0)
        dport = int(pkt[TCP].dport) if TCP in pkt else (int(pkt[UDP].dport) if UDP in pkt else 0)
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

"""Optional live packet capture using Scapy.

Live capture needs:
  * the `scapy` package installed,
  * permission to capture packets (Administrator on Windows + Npcap,
    or root / CAP_NET_RAW on Linux),
  * an AUTHORIZED network only (your own computer / lab network).

If any of that is missing, start() raises RuntimeError with a clear
message and the API returns HTTP 400 - the backend never crashes and
demo mode keeps working.

Packets are grouped into simple flows keyed by
(source IP, destination IP, source port, destination port, protocol).
A flow is classified and stored when it reaches 20 packets or after
about 2 seconds, whichever comes first. This is a teaching prototype,
not a production intrusion-detection sensor.
"""

import threading
import time
from datetime import datetime, timezone

from features import protocol_to_name

FLUSH_PACKET_LIMIT = 20
FLUSH_INTERVAL_SECONDS = 2.0


def scapy_available():
    """Return (True, '') if Scapy can be imported, else (False, reason)."""
    try:
        import scapy.all  # noqa: F401
        return True, ""
    except Exception as exc:
        return False, (
            "Scapy is not available, so live capture cannot start. "
            "Install it with 'pip install scapy' (on Windows also install "
            f"Npcap), or use demo mode instead. Details: {exc}"
        )


class LiveCapture:
    """Captures packets in a background thread and emits flow events."""

    def __init__(self, on_event, on_error=None):
        self.on_event = on_event
        self.on_error = on_error or (lambda message: None)
        self._sniffer = None
        self._flush_thread = None
        self._stop = threading.Event()
        self._flows = {}
        self._lock = threading.Lock()

    @property
    def running(self):
        return self._sniffer is not None and self._sniffer.running

    # ------------------------------------------------------------------
    def start(self, interface=None):
        available, reason = scapy_available()
        if not available:
            raise RuntimeError(reason)

        from scapy.all import AsyncSniffer

        self._stop.clear()
        self._flows = {}
        try:
            self._sniffer = AsyncSniffer(
                iface=interface,
                prn=self._handle_packet,
                store=False,  # do not keep packets in memory
            )
            self._sniffer.start()
        except PermissionError:
            raise RuntimeError(
                "Permission denied for packet capture. Run the backend as "
                "Administrator (Windows, with Npcap installed) or with "
                "sudo (Linux), on a network you are authorized to monitor. "
                "Demo mode does not need these permissions."
            )
        except Exception as exc:
            raise RuntimeError(
                f"Live capture could not start: {exc}. Check that Npcap "
                "(Windows) / libpcap (Linux) is installed and that you "
                "have capture permission, or use demo mode."
            )

        self._flush_thread = threading.Thread(
            target=self._flush_loop, name="capture-flush", daemon=True
        )
        self._flush_thread.start()

    def stop(self):
        self._stop.set()
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None
        self._flush_all()

    # ------------------------------------------------------------------
    def _handle_packet(self, packet):
        """Aggregate one captured packet into its flow record."""
        try:
            from scapy.all import IP, TCP, UDP, ICMP, Raw

            if IP not in packet:
                return
            ip = packet[IP]
            src_port = dst_port = 0
            syn = ack = fin = rst = 0
            if TCP in packet:
                tcp = packet[TCP]
                src_port, dst_port = int(tcp.sport), int(tcp.dport)
                flags = str(tcp.flags)
                syn = 1 if "S" in flags else 0
                ack = 1 if "A" in flags else 0
                fin = 1 if "F" in flags else 0
                rst = 1 if "R" in flags else 0
            elif UDP in packet:
                udp = packet[UDP]
                src_port, dst_port = int(udp.sport), int(udp.dport)
            elif ICMP not in packet:
                return

            key = (ip.src, ip.dst, src_port, dst_port, int(ip.proto))
            payload = len(bytes(packet[Raw].load)) if Raw in packet else 0
            now = time.time()

            with self._lock:
                flow = self._flows.get(key)
                if flow is None:
                    flow = {
                        "source_ip": ip.src,
                        "destination_ip": ip.dst,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "protocol_num": int(ip.proto),
                        "first_seen": now,
                        "last_seen": now,
                        "packet_count": 0,
                        "byte_count": 0,
                        "payload_bytes": 0,
                        "syn_count": 0, "ack_count": 0,
                        "fin_count": 0, "rst_count": 0,
                        "dst_ports": set(),
                    }
                    self._flows[key] = flow
                flow["last_seen"] = now
                flow["packet_count"] += 1
                flow["byte_count"] += len(bytes(packet))
                flow["payload_bytes"] += payload
                flow["syn_count"] += syn
                flow["ack_count"] += ack
                flow["fin_count"] += fin
                flow["rst_count"] += rst
                flow["dst_ports"].add(dst_port)
                ready = flow["packet_count"] >= FLUSH_PACKET_LIMIT
                if ready:
                    del self._flows[key]

            if ready:
                self._emit(flow)
        except Exception:
            # One malformed packet must not stop the capture thread.
            return

    # ------------------------------------------------------------------
    def _flush_loop(self):
        while not self._stop.wait(FLUSH_INTERVAL_SECONDS):
            self._flush_all()

    def _flush_all(self):
        with self._lock:
            flows = list(self._flows.values())
            self._flows = {}
        for flow in flows:
            self._emit(flow)

    def _emit(self, flow):
        duration = max(flow["last_seen"] - flow["first_seen"], 0.001)
        packets = flow["packet_count"]
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source_ip": flow["source_ip"],
            "destination_ip": flow["destination_ip"],
            "src_port": flow["src_port"],
            "dst_port": flow["dst_port"],
            "protocol": protocol_to_name(flow["protocol_num"]),
            "protocol_num": flow["protocol_num"],
            "duration": round(duration, 3),
            "packet_count": packets,
            "byte_count": flow["byte_count"],
            "avg_packet_size": round(flow["byte_count"] / max(packets, 1), 2),
            "packets_per_second": round(packets / duration, 2),
            "bytes_per_second": round(flow["byte_count"] / duration, 2),
            "syn_count": flow["syn_count"],
            "ack_count": flow["ack_count"],
            "fin_count": flow["fin_count"],
            "rst_count": flow["rst_count"],
            "unique_dst_ports": len(flow["dst_ports"]),
            "payload_ratio": round(
                flow["payload_bytes"] / max(flow["byte_count"], 1), 3
            ),
        }
        try:
            self.on_event(event)
        except Exception as exc:
            self.on_error(f"Failed to store captured flow: {exc}")

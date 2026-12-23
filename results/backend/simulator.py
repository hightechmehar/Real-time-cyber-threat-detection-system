"""Demo traffic simulator.

Generates realistic-looking network flow events in a background thread so
the dashboard can be demonstrated without a real network or dataset.
This is SIMULATED data for demonstration only - it is not captured
traffic and must be described that way in the viva/report.

Event mix (approximate):
    65% normal      - web, DNS, email, file transfer patterns
    20% suspicious  - unusual ports, moderate scanning behaviour
    15% malicious   - port scans, flooding, brute-force style patterns

The generated features are still passed through the real detector, so
the predicted class comes from the model/fallback, not from the label
used to generate the pattern.
"""

import json
import os
import random
import threading
from datetime import datetime, timezone

NORMAL_PORTS = [80, 443, 53, 25, 587, 993, 22, 123]
SUSPICIOUS_PORTS = [8080, 3389, 5900, 21, 23, 3306]
ATTACK_PORTS = [23, 445, 3389, 4444, 1433, 135, 139]


def _private_ip(rng):
    return f"192.168.1.{rng.randint(2, 120)}"


def _base_event(rng, dst_port, protocol="TCP"):
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_ip": _private_ip(rng),
        "destination_ip": rng.choice(
            ["192.168.1.1", "192.168.1.10", "8.8.8.8", "1.1.1.1"]
        ),
        "src_port": rng.randint(1024, 65535),
        "dst_port": dst_port,
        "protocol": protocol,
    }


def _finish(event, duration, packets, avg_size, syn, ack, fin, rst,
            unique_ports, payload_ratio):
    event.update(
        {
            "duration": round(duration, 3),
            "packet_count": int(packets),
            "byte_count": int(packets * avg_size),
            "avg_packet_size": round(avg_size, 2),
            "packets_per_second": round(packets / max(duration, 0.001), 2),
            "bytes_per_second": round(packets * avg_size / max(duration, 0.001), 2),
            "syn_count": int(syn),
            "ack_count": int(ack),
            "fin_count": int(fin),
            "rst_count": int(rst),
            "unique_dst_ports": int(unique_ports),
            "payload_ratio": round(payload_ratio, 3),
            "protocol_num": 17 if event["protocol"] == "UDP" else 6,
        }
    )
    return event


_PROFILES = None


def _load_profiles():
    """Load CICIDS2017-derived demo flow profiles (if present).

    simulator_profiles.json contains real feature vectors sampled from
    CICIDS2017 (normal / borderline-attack / clear-attack flows). Demo
    events jitter these profiles slightly, so the trained model sees
    realistic feature combinations. Still SIMULATED demonstration data.
    """
    global _PROFILES
    if _PROFILES is None:
        path = os.path.join(os.path.dirname(__file__), "simulator_profiles.json")
        try:
            with open(path, encoding="utf-8") as fh:
                _PROFILES = json.load(fh)
        except (OSError, json.JSONDecodeError):
            _PROFILES = {}
    return _PROFILES


def _profile_event(rng, kind):
    profiles = _load_profiles().get(kind) or []
    if not profiles:
        return None
    profile = dict(rng.choice(profiles))
    label = profile.pop("_label", kind)
    profile.pop("_p", None)
    # Small jitter so repeated demo events are not identical copies.
    for key in ("duration", "byte_count", "avg_packet_size",
                "packets_per_second", "bytes_per_second"):
        if profile.get(key):
            profile[key] = profile[key] * rng.uniform(0.92, 1.08)
    if profile.get("packet_count"):
        profile["packet_count"] = max(
            1, round(profile["packet_count"] * rng.uniform(0.92, 1.08)))
    for key in ("syn_count", "ack_count", "fin_count", "rst_count"):
        profile[key] = int(profile.get(key, 0))
    profile["dst_port"] = int(profile.get("dst_port", 80)) or 80
    profile["protocol_num"] = 6
    profile["unique_dst_ports"] = (
        rng.randint(20, 200) if "PortScan" in str(label) else 1)
    profile["payload_ratio"] = max(0.0, min(1.0, profile.get("payload_ratio", 0.5)))
    event = _base_event(rng, profile["dst_port"],
                        "UDP" if profile["dst_port"] in (53, 123) else "TCP")
    event.update(profile)
    event["src_port"] = rng.randint(1024, 65535)
    return event


def generate_event(rng=None):
    """Create one simulated flow event (features included)."""
    rng = rng or random
    roll = rng.random()

    # Prefer dataset-derived profiles when available.
    kind = "normal" if roll < 0.65 else "suspicious" if roll < 0.85 else "malicious"
    profile_event = _profile_event(rng, kind)
    if profile_event is not None:
        return profile_event

    if roll < 0.65:
        # ---- Normal traffic: moderate packets, normal ports, clean flags
        port = rng.choice(NORMAL_PORTS)
        protocol = "UDP" if port in (53, 123) else "TCP"
        event = _base_event(rng, port, protocol)
        packets = rng.randint(8, 220)
        return _finish(
            event,
            duration=rng.uniform(0.5, 12),
            packets=packets,
            avg_size=rng.uniform(300, 1300),
            syn=1 if protocol == "TCP" else 0,
            ack=int(packets * rng.uniform(0.4, 0.8)),
            fin=rng.randint(0, 2),
            rst=0,
            unique_ports=1,
            payload_ratio=rng.uniform(0.55, 0.9),
        )

    if roll < 0.85:
        # ---- Suspicious: slow, low-rate connection holding (slowloris
        # style, based on CICIDS2017 attack flow profiles): very long
        # duration, few tiny packets, almost no payload.
        event = _base_event(rng, rng.choice([80, 8080, 3389, 3306]))
        packets = rng.randint(3, 8)
        return _finish(
            event,
            duration=rng.uniform(40, 120),
            packets=packets,
            avg_size=rng.uniform(0, 60),
            syn=rng.randint(0, 1),
            ack=rng.randint(0, 1),
            fin=0,
            rst=rng.randint(0, 1),
            unique_ports=1,
            payload_ratio=rng.uniform(0.0, 0.65),
        )

    # ---- Malicious patterns based on CICIDS2017 attack flow profiles:
    # PortScan flows are tiny and instant; DoS/DDoS flows are long-lived
    # connections to port 80 with large average packet size and very
    # low packet rate. (Medians measured from the dataset itself.)
    attack = rng.choice(["scan", "dos", "ddos"])
    if attack == "scan":
        # PortScan: 2-4 packets, almost no bytes, random destination
        # port, near-zero duration -> extremely high packet rate.
        event = _base_event(rng, rng.randint(20, 60000))
        packets = rng.randint(2, 4)
        return _finish(
            event, duration=rng.uniform(0.00002, 0.002), packets=packets,
            avg_size=rng.uniform(0, 8), syn=rng.randint(0, 1),
            ack=0, fin=0, rst=rng.randint(0, 1),
            unique_ports=rng.randint(20, 200),
            payload_ratio=0.0,
        )
    if attack == "dos":
        # DoS Hulk / GoldenEye style: long duration, port 80, few
        # packets but large payloads, very low packets/second.
        event = _base_event(rng, 80)
        packets = rng.randint(8, 25)
        return _finish(
            event, duration=rng.uniform(20, 120), packets=packets,
            avg_size=rng.uniform(500, 1100), syn=0,
            ack=rng.randint(0, 2), fin=0, rst=0,
            unique_ports=1,
            payload_ratio=rng.uniform(0.9, 0.99),
        )
    # DDoS style: port 80, medium duration, large average packet size.
    event = _base_event(rng, 80)
    packets = rng.randint(6, 20)
    return _finish(
        event, duration=rng.uniform(1, 30), packets=packets,
        avg_size=rng.uniform(600, 1200), syn=0,
        ack=rng.randint(0, 2), fin=0, rst=0,
        unique_ports=1,
        payload_ratio=rng.uniform(0.9, 0.99),
    )


class TrafficSimulator:
    """Background thread that emits a simulated event every interval."""

    def __init__(self, on_event, interval_seconds=2.0):
        self.on_event = on_event          # callback(event_dict)
        self.interval = interval_seconds
        self._stop = threading.Event()
        self._thread = None
        self._rng = random.Random()       # unseeded: different every run

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def start(self):
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="traffic-simulator", daemon=True
        )
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def _run(self):
        # Emit the first event immediately so the dashboard reacts at once,
        # then one event per interval until stopped.
        while not self._stop.is_set():
            try:
                self.on_event(generate_event(self._rng))
            except Exception:
                # A single bad event must never kill the simulator thread.
                pass
            self._stop.wait(self.interval)

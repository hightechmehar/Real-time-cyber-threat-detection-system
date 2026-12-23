"""Flow-feature definitions shared by training, simulation and live capture.

IMPORTANT IDEA FOR VIVA:
A machine-learning model must receive live features in exactly the same
order and meaning as the features it was trained on. FEATURES below is
therefore the single source of truth for the feature vector order.
"""

# The 15 numeric flow features used by the demo model and live prediction.
FEATURES = [
    "duration",             # flow duration in seconds
    "protocol_num",         # 6 = TCP, 17 = UDP, 1 = ICMP
    "src_port",             # source port
    "dst_port",             # destination port
    "packet_count",         # total packets in the flow
    "byte_count",           # total bytes in the flow
    "avg_packet_size",      # byte_count / packet_count
    "packets_per_second",   # packet_count / duration
    "bytes_per_second",     # byte_count / duration
    "syn_count",            # TCP SYN flags (connection attempts / scans)
    "ack_count",            # TCP ACK flags
    "fin_count",            # TCP FIN flags (connection closing)
    "rst_count",            # TCP RST flags (reset / refused connections)
    "unique_dst_ports",     # distinct destination ports contacted
    "payload_ratio",        # payload bytes / total bytes (0 to 1)
]

PROTOCOL_NUMBERS = {"ICMP": 1, "TCP": 6, "UDP": 17}
PROTOCOL_NAMES = {v: k for k, v in PROTOCOL_NUMBERS.items()}


def protocol_to_num(protocol):
    """Convert 'TCP'/'UDP'/'ICMP' (or a number) to its protocol number."""
    if isinstance(protocol, (int, float)):
        return int(protocol)
    return PROTOCOL_NUMBERS.get(str(protocol).strip().upper(), 6)


def protocol_to_name(protocol_num):
    """Convert a protocol number back to a readable name."""
    return PROTOCOL_NAMES.get(int(protocol_num), "TCP")


def derive_features(event):
    """Return a complete feature dict from a (possibly partial) event dict.

    Missing derived values (averages/rates) are calculated from the basic
    counters so the simulator, live capture and /api/predict all behave
    the same way.
    """
    f = dict(event or {})

    # Protocol may arrive as a name ("TCP") or as protocol_num.
    if "protocol_num" not in f and "protocol" in f:
        f["protocol_num"] = protocol_to_num(f["protocol"])

    duration = float(f.get("duration", 1.0) or 1.0)
    if duration <= 0:
        duration = 1.0
    packets = float(f.get("packet_count", 0) or 0)
    bytes_total = float(f.get("byte_count", 0) or 0)

    f.setdefault("duration", duration)
    f.setdefault("avg_packet_size", bytes_total / packets if packets else 0.0)
    f.setdefault("packets_per_second", packets / duration)
    f.setdefault("bytes_per_second", bytes_total / duration)
    f.setdefault("unique_dst_ports", 1)
    f.setdefault("payload_ratio", 0.7)
    for flag in ("syn_count", "ack_count", "fin_count", "rst_count"):
        f.setdefault(flag, 0)
    return f


def build_feature_vector(feature_dict, feature_order=None):
    """Validate a feature dict and return values in FEATURES order.

    Raises ValueError with a clear message if a value is not numeric or a
    port is outside the valid 0-65535 range. Missing features default to 0
    so a partial request still produces a prediction instead of crashing.
    """
    order = feature_order or FEATURES
    values = derive_features(feature_dict)
    vector = []
    for name in order:
        raw = values.get(name, 0)
        try:
            value = float(raw)
        except (TypeError, ValueError):
            raise ValueError(f"Feature '{name}' must be a number, got {raw!r}.")
        # Guard against NaN / infinity coming from JSON or CSV data.
        if value != value or value in (float("inf"), float("-inf")):
            value = 0.0
        if name in ("src_port", "dst_port") and not (0 <= value <= 65535):
            raise ValueError(f"Feature '{name}' must be between 0 and 65535.")
        if value < 0:
            value = 0.0
        vector.append(value)
    return vector

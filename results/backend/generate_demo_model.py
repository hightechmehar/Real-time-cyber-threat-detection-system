"""Train a DEMO Random Forest model on synthetic (generated) data.

WHY THIS FILE EXISTS
--------------------
The real CICIDS2017 dataset was not available when this prototype was
built, so this script generates clearly-labelled SYNTHETIC flow data
(normal patterns vs scan/flood/brute-force patterns), trains a Random
Forest on it, and evaluates it on a held-out test split. The metrics it
prints/saves are real measurements *on synthetic data only* - they must
never be presented as CICIDS2017 or real-world results.

Run it once before starting the backend:
    python generate_demo_model.py

It creates:
    model/model.pkl            trained Random Forest
    model/model_metadata.json  dataset name, features, measured metrics
"""

import json
import os
import sys
from datetime import datetime, timezone

import numpy as np

import config
import database
from features import FEATURES

SEED = 42
SAMPLES_PER_CLASS = 3000


def generate_synthetic_data(samples_per_class=SAMPLES_PER_CLASS, seed=SEED):
    """Create synthetic normal (0) and attack (1) flow-feature rows.

    Distributions overlap slightly (noise) so the evaluation metrics are
    realistic instead of a suspicious perfect 100%.
    Returns (X, y) as numpy arrays with columns in FEATURES order.
    """
    rng = np.random.default_rng(seed)
    n = samples_per_class

    # ---------------- Normal traffic ----------------
    normal = {
        "duration": rng.uniform(0.5, 15, n),
        "protocol_num": rng.choice([6, 17], n, p=[0.85, 0.15]),
        "src_port": rng.integers(1024, 65535, n),
        "dst_port": rng.choice([80, 443, 53, 25, 587, 993, 22], n),
        "packet_count": rng.integers(8, 260, n),
        "avg_packet_size": rng.normal(750, 280, n).clip(120, 1500),
        "syn_count": rng.integers(0, 3, n),
        "fin_count": rng.integers(0, 3, n),
        "rst_count": rng.integers(0, 2, n),
        "unique_dst_ports": rng.integers(1, 3, n),
        "payload_ratio": rng.normal(0.72, 0.12, n).clip(0.1, 0.95),
    }
    normal["byte_count"] = normal["packet_count"] * normal["avg_packet_size"]
    normal["ack_count"] = (normal["packet_count"] * rng.uniform(0.4, 0.8, n)).astype(int)
    normal["packets_per_second"] = normal["packet_count"] / normal["duration"]
    normal["bytes_per_second"] = normal["byte_count"] / normal["duration"]

    # ---------------- Attack traffic (scan + flood + brute force) ----------------
    attack_type = rng.choice(["scan", "flood", "bruteforce"], n)
    attack = {
        "duration": rng.uniform(0.3, 12, n),
        "protocol_num": np.full(n, 6),
        "src_port": rng.integers(1024, 65535, n),
        "dst_port": rng.choice([23, 445, 3389, 4444, 1433, 135, 21, 8080], n),
        "packet_count": np.where(
            attack_type == "flood",
            rng.integers(1500, 9000, n),
            rng.integers(150, 1600, n),
        ),
        "avg_packet_size": rng.normal(150, 90, n).clip(42, 600),
        "syn_count": rng.integers(30, 450, n),
        "fin_count": rng.integers(0, 60, n),
        "rst_count": rng.integers(5, 160, n),
        "unique_dst_ports": np.where(
            attack_type == "scan",
            rng.integers(30, 320, n),
            rng.integers(1, 6, n),
        ),
        "payload_ratio": rng.normal(0.22, 0.15, n).clip(0.0, 0.8),
    }
    attack["byte_count"] = attack["packet_count"] * attack["avg_packet_size"]
    attack["ack_count"] = (attack["packet_count"] * rng.uniform(0.02, 0.4, n)).astype(int)
    attack["packets_per_second"] = attack["packet_count"] / attack["duration"]
    attack["bytes_per_second"] = attack["byte_count"] / attack["duration"]

    # Add a little label noise: a few rows of each class look like the other.
    X_normal = np.column_stack([normal[name] for name in FEATURES]).astype(float)
    X_attack = np.column_stack([attack[name] for name in FEATURES]).astype(float)
    X = np.vstack([X_normal, X_attack])
    y = np.array([0] * n + [1] * n)
    flip = rng.random(len(y)) < 0.01
    y[flip] = 1 - y[flip]
    return X, y


def main():
    try:
        import joblib
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import (
            accuracy_score, confusion_matrix, f1_score,
            precision_score, recall_score,
        )
        from sklearn.model_selection import train_test_split
    except ImportError as exc:
        print(f"Missing package: {exc}. Run: pip install -r requirements.txt")
        return 1

    print("Generating synthetic demo data (NOT CICIDS2017, NOT real traffic)...")
    X, y = generate_synthetic_data()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=SEED, stratify=y
    )

    print(f"Training Random Forest on {len(X_train)} rows, "
          f"testing on {len(X_test)} held-out rows...")
    model = RandomForestClassifier(
        n_estimators=200, max_depth=None, min_samples_leaf=2,
        n_jobs=-1, random_state=SEED,
    )
    model.fit(X_train, y_train)

    predicted = model.predict(X_test)
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, predicted)), 4),
        "precision": round(float(precision_score(y_test, predicted, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, predicted, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, predicted, zero_division=0)), 4),
        # [[true_negative, false_positive], [false_negative, true_positive]]
        "confusion_matrix": confusion_matrix(y_test, predicted).tolist(),
        "test_samples": int(len(y_test)),
    }

    os.makedirs(config.MODEL_DIR, exist_ok=True)
    joblib.dump(model, config.MODEL_PATH)

    metadata = {
        "model_name": "Random Forest (demo)",
        "version": "demo-1.0",
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset": "Synthetic demo data (not CICIDS2017)",
        "features": FEATURES,
        "metrics": metrics,
        "note": (
            "Trained on synthetic generated data for demonstration only. "
            "Metrics describe performance on held-out synthetic data, "
            "not on CICIDS2017 or real network traffic."
        ),
    }
    with open(config.METADATA_PATH, "w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)

    database.init_db()
    database.record_model(metadata)

    print("\nDemo model saved:")
    print(f"  {config.MODEL_PATH}")
    print(f"  {config.METADATA_PATH}")
    print("\nMeasured metrics on held-out SYNTHETIC test data:")
    for key, value in metrics.items():
        print(f"  {key}: {value}")
    print("\nReminder: these numbers are for the synthetic demo only.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

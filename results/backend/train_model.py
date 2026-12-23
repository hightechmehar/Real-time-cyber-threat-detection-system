"""Train the Random Forest model on the CICIDS2017 dataset.

Download "MachineLearningCSV.zip" from the Canadian Institute for
Cybersecurity (University of New Brunswick), unzip it, then run:

    python train_model.py --dataset C:\\datasets\\MachineLearningCVE

WHAT THIS SCRIPT DOES
---------------------
1. Loads every CSV in the dataset folder (the 8 CICIDS2017 day files).
2. Maps the CICIDS2017 columns onto this project's 15 live flow
   features (see features.py FEATURES), so the trained model can
   classify both dataset flows AND live/demo traffic in the dashboard.
   Mapping (CICIDS2017 -> project feature):
       Flow Duration (microseconds) / 1e6   -> duration (seconds)
       (no protocol column; assumed TCP=6)  -> protocol_num
       (no source-port column; 0)           -> src_port
       Destination Port                     -> dst_port
       Total Fwd + Total Backward Packets   -> packet_count
       Total Length of Fwd + Bwd Packets    -> byte_count
       Average Packet Size                  -> avg_packet_size
       Flow Packets/s                       -> packets_per_second
       Flow Bytes/s                         -> bytes_per_second
       SYN / ACK / FIN / RST Flag Count     -> syn/ack/fin/rst_count
       (one destination port per flow; 1)    -> unique_dst_ports
       (bytes - header bytes) / bytes       -> payload_ratio
3. Converts labels to binary: BENIGN = 0, every attack type = 1.
4. Cleans infinity/NaN values, stratified train/test split.
5. Trains a Random Forest (200 trees, class_weight balanced) and
   saves model/model.pkl + model/model_metadata.json with REAL
   measured accuracy / precision / recall / F1 / confusion matrix.

Use --max-rows to train on a random sample first (faster on a laptop),
for example:  python train_model.py --dataset ... --max-rows 600000
"""

import argparse
import glob
import json
import os
import sys
from datetime import datetime, timezone

import config
import database
from features import FEATURES

# CICIDS2017 columns needed for the feature mapping (+ Label).
CICIDS_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Fwd Header Length",
    "Bwd Header Length",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Label",
]


def find_csv_files(dataset_path):
    """Return list of CSV files from a file path or a folder path."""
    if os.path.isfile(dataset_path):
        return [dataset_path]
    if os.path.isdir(dataset_path):
        return sorted(
            glob.glob(os.path.join(dataset_path, "**", "*.csv"), recursive=True)
        )
    return []


def load_dataset(files):
    """Load CICIDS2017 CSVs, keeping only the columns we need.

    Reading only the mapped columns keeps memory use low enough for a
    normal laptop even though the full dataset is ~2.8 million rows.
    """
    import pandas as pd

    frames = []
    for path in files:
        print(f"Loading {os.path.basename(path)} ...")
        header = pd.read_csv(path, nrows=0)
        # CICIDS2017 column names contain leading spaces; map stripped
        # name -> original name so usecols can find them.
        stripped = {str(c).strip(): c for c in header.columns}
        wanted = [stripped[name] for name in CICIDS_COLUMNS if name in stripped]
        if "Label" not in stripped:
            raise ValueError(f"No 'Label' column found in {path}")
        frame = pd.read_csv(path, usecols=wanted, low_memory=False)
        frame.columns = [str(c).strip() for c in frame.columns]
        # Fwd Header Length appears twice in CICIDS2017; pandas renames
        # the duplicate to "...1" - keep only the first occurrence.
        frame = frame.loc[:, ~frame.columns.duplicated()]
        frames.append(frame)
        print(f"  {len(frame):,} rows")
    if not frames:
        raise ValueError("No CSV data could be loaded.")
    return pd.concat(frames, ignore_index=True)


def map_to_live_features(frame):
    """Map CICIDS2017 columns to the project's 15 live features."""
    import numpy as np
    import pandas as pd

    def col(name, default=0.0):
        if name in frame.columns:
            return pd.to_numeric(frame[name], errors="coerce")
        return pd.Series(default, index=frame.index, dtype=float)

    packet_count = col("Total Fwd Packets") + col("Total Backward Packets")
    byte_count = (
        col("Total Length of Fwd Packets") + col("Total Length of Bwd Packets")
    )
    header_bytes = col("Fwd Header Length") + col("Bwd Header Length")
    payload_ratio = ((byte_count - header_bytes) / byte_count.replace(0, np.nan))

    features = pd.DataFrame(index=frame.index)
    features["duration"] = col("Flow Duration") / 1_000_000.0  # us -> s
    features["protocol_num"] = 6        # CICIDS2017 CSV has no protocol col
    features["src_port"] = 0            # ... and no source-port column
    features["dst_port"] = col("Destination Port")
    features["packet_count"] = packet_count
    features["byte_count"] = byte_count
    features["avg_packet_size"] = col("Average Packet Size")
    features["packets_per_second"] = col("Flow Packets/s")
    features["bytes_per_second"] = col("Flow Bytes/s")
    features["syn_count"] = col("SYN Flag Count")
    features["ack_count"] = col("ACK Flag Count")
    features["fin_count"] = col("FIN Flag Count")
    features["rst_count"] = col("RST Flag Count")
    features["unique_dst_ports"] = 1    # one destination port per flow
    features["payload_ratio"] = payload_ratio.clip(0, 1)

    features = features[FEATURES]  # exact live feature order
    features = features.replace([np.inf, -np.inf], np.nan)
    features = features.fillna(features.median(numeric_only=True)).fillna(0)
    features = features.clip(lower=0)
    return features.astype("float64")


def prepare_xy(frame):
    """Return mapped features X, binary labels y, original label counts."""
    labels = frame["Label"].astype(str).str.strip()
    y = (labels.str.upper() != "BENIGN").astype(int)
    counts = labels.value_counts().to_dict()
    print("Label distribution (original):")
    for name, count in counts.items():
        print(f"  {name}: {count:,}")
    print(f"Binary labels: benign={int((y == 0).sum()):,}, "
          f"attack={int((y == 1).sum()):,}")
    if y.nunique() < 2:
        raise ValueError("Dataset contains only one class; cannot train.")
    return map_to_live_features(frame), y, {k: int(v) for k, v in counts.items()}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Train Random Forest on CICIDS2017 (mapped to live features)."
    )
    parser.add_argument(
        "--dataset", required=True,
        help="Path to the unzipped CICIDS2017 folder (MachineLearningCVE) "
             "or a single CSV file.",
    )
    parser.add_argument(
        "--dataset-name",
        default="CICIDS2017 (MachineLearningCSV)",
        help="Name recorded in model metadata.",
    )
    parser.add_argument("--test-size", type=float, default=0.25)
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument(
        "--max-rows", type=int, default=None,
        help="Optional cap on rows (random sample) for faster training.",
    )
    args = parser.parse_args(argv)

    try:
        import joblib
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import (
            accuracy_score, classification_report, confusion_matrix,
            f1_score, precision_score, recall_score,
        )
        from sklearn.model_selection import train_test_split
    except ImportError as exc:
        print(f"Missing package: {exc}. Run: pip install -r requirements.txt")
        return 1

    files = find_csv_files(args.dataset)
    if not files:
        print(
            f"ERROR: No CSV file(s) found at '{args.dataset}'.\n"
            "Download MachineLearningCSV.zip from the Canadian Institute "
            "for Cybersecurity (unb.ca/cic/datasets/ids-2017.html), unzip "
            "it, and pass the folder path, e.g.:\n"
            "    python train_model.py --dataset C:\\datasets\\MachineLearningCVE"
        )
        return 1

    try:
        frame = load_dataset(files)
        total_rows = len(frame)
        if args.max_rows and total_rows > args.max_rows:
            frame = frame.sample(n=args.max_rows, random_state=42)
            print(f"Sampled {args.max_rows:,} of {total_rows:,} rows.")
        X, y, label_counts = prepare_xy(frame)
    except Exception as exc:
        print(f"ERROR while preparing dataset: {exc}")
        return 1

    print(f"Features used: {len(X.columns)} live flow features, {len(X):,} rows.")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y
    )
    print(f"Train rows: {len(X_train):,}   Test rows: {len(X_test):,}")

    print(f"Training Random Forest ({args.n_estimators} trees)...")
    model = RandomForestClassifier(
        n_estimators=args.n_estimators,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=42,
    )
    model.fit(X_train, y_train)

    predicted = model.predict(X_test)
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, predicted)), 4),
        "precision": round(float(precision_score(y_test, predicted, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, predicted, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, predicted, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_test, predicted).tolist(),
        "test_samples": int(len(y_test)),
    }
    report = classification_report(
        y_test, predicted, target_names=["BENIGN", "ATTACK"],
        output_dict=True, zero_division=0,
    )
    importances = {
        name: round(float(value), 4)
        for name, value in sorted(
            zip(FEATURES, model.feature_importances_),
            key=lambda pair: pair[1], reverse=True,
        )
    }

    os.makedirs(config.MODEL_DIR, exist_ok=True)
    joblib.dump(model, config.MODEL_PATH, compress=3)
    metadata = {
        "model_name": "Random Forest",
        "version": "1.0",
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset": args.dataset_name,
        "dataset_rows_total": int(total_rows),
        "rows_used": int(len(X)),
        "label_counts": label_counts,
        "features": FEATURES,
        "feature_mapping": "CICIDS2017 columns mapped to the 15 live "
                           "flow features in features.py (see train_model.py).",
        "metrics": metrics,
        "classification_report": report,
        "feature_importances": importances,
        "note": "Metrics measured on a held-out stratified test split of "
                "CICIDS2017. The model uses the same 15 features as live "
                "prediction, so it also runs in the dashboard.",
    }
    with open(config.METADATA_PATH, "w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)

    database.init_db()
    database.record_model(metadata)

    print("\nModel saved:")
    print(f"  {config.MODEL_PATH}")
    print(f"  {config.METADATA_PATH}")
    print("\nMeasured metrics on held-out CICIDS2017 test data:")
    for key, value in metrics.items():
        print(f"  {key}: {value}")
    print("\nRestart the backend (py app.py) to use the trained model.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

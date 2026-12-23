"""Threat detector: Random Forest model with a rule-based fallback.

How prediction works
--------------------
1. If backend/model/model.pkl exists, it is loaded with joblib.
2. The model returns the probability that a flow is malicious
   (predict_proba). That probability is converted to a class:
       p < 0.40          -> Normal
       0.40 <= p <= 0.70 -> Suspicious
       p > 0.70          -> Malicious
3. If no model file exists (or its feature schema does not match the
   live FEATURES list), a small, clearly labelled rule-based scorer is
   used instead so the demo still works. In that case model_loaded is
   False and the API says so honestly.
"""

import json
import math
import os
import threading

import config
from features import FEATURES, build_feature_vector, derive_features

# Ports commonly abused by attacks / rarely used by normal student traffic.
SUSPICIOUS_PORTS = {21, 23, 135, 139, 445, 1433, 3306, 3389, 4444, 5900, 8080}


def classify_probability(probability):
    """Convert malicious probability -> (predicted_class, confidence, severity)."""
    p = max(0.0, min(1.0, float(probability)))
    if p < config.SUSPICIOUS_THRESHOLD:
        return "Normal", round(1.0 - p, 4), "Low"
    if p <= config.MALICIOUS_THRESHOLD:
        severity = "High" if p >= 0.65 else "Medium"
        return "Suspicious", round(p, 4), severity
    severity = "Critical" if p >= config.CRITICAL_THRESHOLD else "High"
    return "Malicious", round(p, 4), severity


def rule_based_probability(feature_dict):
    """Simple explainable fallback scorer (NOT machine learning).

    Each suspicious signal adds points; the total is squashed into a
    0-1 probability with a logistic function. This exists only so the
    dashboard can be demonstrated before a model is trained.
    """
    f = derive_features(feature_dict)
    score = -2.2  # start from "probably normal"

    if int(f.get("dst_port", 0) or 0) in SUSPICIOUS_PORTS:
        score += 1.1
    # Many SYN flags with few ACKs looks like a port scan.
    if float(f.get("syn_count", 0)) >= 10:
        score += 1.4
    elif float(f.get("syn_count", 0)) >= 4:
        score += 0.7
    if float(f.get("rst_count", 0)) >= 5:
        score += 0.8
    if float(f.get("unique_dst_ports", 1)) >= 20:
        score += 1.5
    elif float(f.get("unique_dst_ports", 1)) >= 8:
        score += 0.8
    # Very high packet rate looks like flooding / denial of service.
    if float(f.get("packets_per_second", 0)) >= 500:
        score += 1.6
    elif float(f.get("packets_per_second", 0)) >= 150:
        score += 0.9
    if float(f.get("bytes_per_second", 0)) >= 500_000:
        score += 0.8
    # Tiny packets at high rate are typical of scanning/flooding tools.
    if 0 < float(f.get("avg_packet_size", 0)) < 80 and float(
        f.get("packet_count", 0)
    ) > 50:
        score += 0.7

    probability = 1.0 / (1.0 + math.exp(-score))
    return max(0.02, min(0.98, probability))


class ThreatDetector:
    """Loads the trained model (if any) and classifies flow features."""

    def __init__(self, model_dir=None):
        self.model_dir = model_dir or config.MODEL_DIR
        self.model_path = os.path.join(self.model_dir, "model.pkl")
        self.metadata_path = os.path.join(self.model_dir, "model_metadata.json")
        self.model = None
        self.metadata = {}
        self.model_loaded = False
        self.compatible = False
        self.load_error = None
        self._lock = threading.Lock()
        self.load()

    # ------------------------------------------------------------------
    def load(self):
        """(Re)load model + metadata from disk. Safe if files are missing."""
        self.model = None
        self.metadata = {}
        self.model_loaded = False
        self.compatible = False
        self.load_error = None

        if os.path.exists(self.metadata_path):
            try:
                with open(self.metadata_path, "r", encoding="utf-8") as fh:
                    self.metadata = json.load(fh)
            except (OSError, json.JSONDecodeError) as exc:
                self.load_error = f"Could not read model metadata: {exc}"

        if not os.path.exists(self.model_path):
            return  # No model yet -> rule-based fallback will be used.

        try:
            import joblib  # imported here so a missing package cannot crash startup

            self.model = joblib.load(self.model_path)
        except Exception as exc:  # corrupt file, version mismatch, etc.
            self.load_error = f"Could not load model file: {exc}"
            self.model = None
            return

        # The model can only classify live traffic if every feature it was
        # trained on is one of our live FEATURES. A CICIDS2017 model trained
        # on the dataset's own columns is therefore reported honestly as
        # incompatible with live capture until a feature mapping is built.
        trained_features = self.metadata.get("features") or FEATURES
        self.compatible = all(name in FEATURES for name in trained_features)
        self.model_loaded = True

    # ------------------------------------------------------------------
    @property
    def model_name(self):
        if self.model_loaded:
            return self.metadata.get("model_name", "Random Forest")
        return "Rule-based fallback (no trained model)"

    def model_info(self):
        """Dictionary returned by GET /api/model."""
        if self.model_loaded and self.compatible:
            note = "Trained model is loaded and used for live prediction."
        elif self.model_loaded and not self.compatible:
            note = (
                "A trained model exists, but it was trained on dataset "
                "features that do not match the live feature schema, so "
                "live prediction uses the rule-based fallback. Retrain "
                "with matching features or build a feature mapping."
            )
        else:
            note = (
                "No trained model found in backend/model/. Run "
                "generate_demo_model.py for a synthetic demo model, or "
                "train_model.py with a real dataset. Until then a "
                "rule-based fallback is used and labelled as such."
            )
        if self.load_error:
            note += " " + self.load_error
        return {
            "model_loaded": bool(self.model_loaded and self.compatible),
            "model_name": self.metadata.get("model_name", self.model_name),
            "version": self.metadata.get("version"),
            "trained_at": self.metadata.get("trained_at"),
            "dataset": self.metadata.get("dataset"),
            "metrics": self.metadata.get("metrics") or {},
            "features": self.metadata.get("features") or FEATURES,
            "note": note,
        }

    # ------------------------------------------------------------------
    def predict(self, feature_dict):
        """Classify one flow. Returns the prediction dictionary.

        Keys: predicted_class, confidence, severity,
              probability_malicious, model_name
        """
        probability = None

        if self.model is not None and self.compatible:
            trained_features = self.metadata.get("features") or FEATURES
            vector = build_feature_vector(feature_dict, trained_features)
            # Models trained on a DataFrame expect named features.
            if hasattr(self.model, "feature_names_in_"):
                import pandas as pd

                model_input = pd.DataFrame([vector], columns=trained_features)
            else:
                model_input = [vector]
            with self._lock:
                if hasattr(self.model, "predict_proba"):
                    probabilities = self.model.predict_proba(model_input)[0]
                    classes = list(getattr(self.model, "classes_", [0, 1]))
                    # Probability of the "attack" class (label 1).
                    probability = float(probabilities[classes.index(1)]) \
                        if 1 in classes else float(probabilities[-1])
                else:
                    probability = float(self.model.predict(model_input)[0])

        if probability is None:
            probability = rule_based_probability(feature_dict)

        predicted_class, confidence, severity = classify_probability(probability)
        return {
            "predicted_class": predicted_class,
            "confidence": confidence,
            "severity": severity,
            "probability_malicious": round(float(probability), 4),
            "model_name": self.model_name,
        }

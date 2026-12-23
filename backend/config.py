"""Central configuration for the backend.

All paths are built relative to this file, so the project can be copied to
another computer/folder and still work without editing absolute paths.
Environment variables can override the defaults when needed.
"""

import os

# Folder containing this file (the backend folder).
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# SQLite database file. Override with CYBER_DB_PATH if required.
DB_PATH = os.environ.get(
    "CYBER_DB_PATH", os.path.join(BASE_DIR, "cyber_threat.db")
)

# Trained model + its metadata live in backend/model/.
MODEL_DIR = os.environ.get("CYBER_MODEL_DIR", os.path.join(BASE_DIR, "model"))
MODEL_PATH = os.path.join(MODEL_DIR, "model.pkl")
METADATA_PATH = os.path.join(MODEL_DIR, "model_metadata.json")

# Flask server settings. The React frontend runs on port 5173 (Vite).
HOST = os.environ.get("CYBER_HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", os.environ.get("CYBER_PORT", "5000")))
FRONTEND_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]

# Demo simulator: one simulated flow event every N seconds.
SIMULATOR_INTERVAL_SECONDS = float(
    os.environ.get("CYBER_SIMULATOR_INTERVAL", "2")
)

# Probability thresholds used to convert the model's malicious-traffic
# probability into the three classes shown on the dashboard.
SUSPICIOUS_THRESHOLD = 0.40   # probability >= 0.40  -> Suspicious
MALICIOUS_THRESHOLD = 0.70    # probability >  0.70  -> Malicious
CRITICAL_THRESHOLD = 0.90     # Malicious + >= 0.90  -> Critical severity

# Demo login account seeded into the database on first startup.
# This is ONLY for the university demonstration. Change it before any
# real deployment; never use these credentials on a public server.
DEMO_USERNAME = "admin"
DEMO_PASSWORD = "admin123"
DEMO_ROLE = "Administrator"

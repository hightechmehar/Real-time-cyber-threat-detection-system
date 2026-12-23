"""Flask REST API for the AI-Based Real-Time Cyber Threat Detection System.

Run it with:
    python app.py
Then the API is available at http://127.0.0.1:5000
The React frontend (http://localhost:5173) talks to these endpoints.

Demo login (seeded automatically):  username "admin", password "admin123"

Endpoint summary (see README_BACKEND.md for full details):
    POST  /api/login
    GET   /api/status
    POST  /api/monitoring/start     {"mode": "demo" | "live"}
    POST  /api/monitoring/stop
    GET   /api/alerts?limit=50&status=New
    GET   /api/alerts/<id>
    PATCH /api/alerts/<id>/status   {"status": "Acknowledged"}
    GET   /api/events/history?limit=100
    GET   /api/statistics
    GET   /api/model
    POST  /api/predict              {"features": {...}}
"""

import secrets
import threading
import time
from datetime import datetime, timezone

import os

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS

import config
import database
from capture import LiveCapture
from detector import ThreatDetector
from features import derive_features
from simulator import TrafficSimulator


class MonitoringState:
    """Holds the running simulator/capture and shared backend state.

    One instance is created per Flask app. `process_event` is the single
    pipeline every event goes through, whether it came from the demo
    simulator or from live Scapy capture:

        event -> derive features -> detector.predict -> store in SQLite
              -> alert row is created automatically if not Normal
    """

    def __init__(self, db_path=None, model_dir=None, simulator_interval=None):
        self.db_path = db_path
        self.detector = ThreatDetector(model_dir=model_dir)
        self.mode = "demo"            # last used / default mode
        self.monitoring = False
        self.started_at = None        # ISO timestamp string
        self._started_monotonic = None
        self.last_error = None
        self._lock = threading.Lock()
        self.simulator = TrafficSimulator(
            self.process_event,
            interval_seconds=(
                simulator_interval
                if simulator_interval is not None
                else config.SIMULATOR_INTERVAL_SECONDS
            ),
        )
        self.capture = LiveCapture(self.process_event, on_error=self._set_error)
        self.tokens = set()           # simple in-memory demo login tokens

    # ------------------------------------------------------------------
    def _set_error(self, message):
        self.last_error = message

    def process_event(self, event):
        """Classify one flow event and store it (plus alert if needed)."""
        features = derive_features(event)
        prediction = self.detector.predict(features)
        stored_event = dict(event)
        stored_event["features"] = {
            k: features[k] for k in features if isinstance(features[k], (int, float))
        }
        return database.store_event(stored_event, prediction, db_path=self.db_path)

    # ------------------------------------------------------------------
    def start(self, mode):
        """Start monitoring in 'demo' or 'live' mode.

        Raises ValueError for an unknown mode and RuntimeError when live
        capture cannot start (Scapy missing / no permission).
        """
        if mode not in ("demo", "live"):
            raise ValueError("Mode must be 'demo' or 'live'.")
        with self._lock:
            if self.monitoring and self.mode == mode:
                return self.status()
            self._stop_locked()
            if mode == "live":
                # May raise RuntimeError with a clear, user-facing message.
                self.capture.start()
            else:
                self.simulator.start()
            self.mode = mode
            self.monitoring = True
            self.last_error = None
            self.started_at = datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            )
            self._started_monotonic = time.monotonic()
            return self.status()

    def stop(self):
        with self._lock:
            self._stop_locked()
            return self.status()

    def _stop_locked(self):
        self.simulator.stop()
        self.capture.stop()
        self.monitoring = False
        self.started_at = None
        self._started_monotonic = None

    # ------------------------------------------------------------------
    def status(self):
        uptime = 0
        if self.monitoring and self._started_monotonic is not None:
            uptime = int(time.monotonic() - self._started_monotonic)
        info = self.detector.model_info()
        return {
            "monitoring": self.monitoring,
            "mode": self.mode,
            "model_loaded": info["model_loaded"],
            "model_name": info["model_name"],
            "started_at": self.started_at,
            "events_processed": database.count_events(db_path=self.db_path),
            "uptime_seconds": uptime,
            "last_error": self.last_error,
        }


def _clamp_limit(raw, default, maximum=500):
    """Parse a ?limit= query parameter safely."""
    try:
        value = int(raw) if raw is not None else default
    except (TypeError, ValueError):
        value = default
    return max(1, min(value, maximum))


def create_app(db_path=None, model_dir=None, simulator_interval=None):
    """Application factory (also used by the tests with a temp database)."""
    app = Flask(__name__)
    CORS(app, origins=config.FRONTEND_ORIGINS)

    database.init_db(db_path=db_path)
    state = MonitoringState(
        db_path=db_path,
        model_dir=model_dir,
        simulator_interval=simulator_interval,
    )
    app.extensions["monitoring_state"] = state

    # ------------------------------------------------------------------
    @app.get("/")
    def index():
        return jsonify(
            {
                "service": "AI-Based Real-Time Cyber Threat Detection API",
                "status": "running",
                "documentation": "See README_BACKEND.md",
            }
        )

    @app.post("/api/login")
    def login():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        user = database.get_user(username, db_path=db_path) if username else None
        if user is None or not database.verify_password(
            user["password_hash"], password
        ):
            return jsonify(
                {"success": False, "error": "Invalid username or password."}
            ), 401
        token = secrets.token_hex(24)
        state.tokens.add(token)
        return jsonify(
            {
                "success": True,
                "token": token,
                "user": {"username": user["username"], "role": user["role"]},
            }
        )

    @app.get("/api/status")
    def status():
        return jsonify(state.status())

    @app.post("/api/monitoring/start")
    def monitoring_start():
        data = request.get_json(silent=True) or {}
        mode = str(data.get("mode", "demo")).strip().lower()
        try:
            return jsonify(state.start(mode))
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        except RuntimeError as exc:
            # Live capture unavailable (Scapy/permission): clear 400,
            # backend keeps running and demo mode remains available.
            return jsonify({"success": False, "error": str(exc)}), 400

    @app.post("/api/monitoring/stop")
    def monitoring_stop():
        return jsonify(state.stop())

    @app.get("/api/alerts")
    def alerts():
        limit = _clamp_limit(request.args.get("limit"), default=50)
        status_filter = request.args.get("status")
        if status_filter and status_filter not in database.VALID_ALERT_STATUSES:
            return jsonify(
                {
                    "success": False,
                    "error": "Status filter must be one of: "
                    + ", ".join(database.VALID_ALERT_STATUSES),
                }
            ), 400
        return jsonify(
            {
                "alerts": database.list_alerts(
                    limit=limit, status=status_filter, db_path=db_path
                )
            }
        )

    @app.get("/api/alerts/<int:alert_id>")
    def alert_detail(alert_id):
        alert = database.get_alert(alert_id, db_path=db_path)
        if alert is None:
            return jsonify({"success": False, "error": "Alert not found."}), 404
        return jsonify({"alert": alert})

    @app.patch("/api/alerts/<int:alert_id>/status")
    def alert_status(alert_id):
        data = request.get_json(silent=True) or {}
        new_status = str(data.get("status", "")).strip()
        try:
            alert = database.update_alert_status(
                alert_id, new_status, db_path=db_path
            )
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        if alert is None:
            return jsonify({"success": False, "error": "Alert not found."}), 404
        return jsonify({"success": True, "alert": alert})

    @app.get("/api/events/history")
    def events_history():
        limit = _clamp_limit(request.args.get("limit"), default=100)
        return jsonify(
            {"events": database.list_history(limit=limit, db_path=db_path)}
        )

    @app.get("/api/statistics")
    def statistics():
        return jsonify(database.statistics(db_path=db_path))

    @app.get("/api/model")
    def model():
        return jsonify(state.detector.model_info())

    @app.post("/api/predict")
    def predict():
        data = request.get_json(silent=True) or {}
        features = data.get("features", data)
        if not isinstance(features, dict) or not features:
            return jsonify(
                {
                    "success": False,
                    "error": "Send JSON like {\"features\": {\"packet_count\": 10, ...}}.",
                }
            ), 400
        try:
            prediction = state.detector.predict(features)
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        return jsonify(
            {
                "predicted_class": prediction["predicted_class"],
                "confidence": prediction["confidence"],
                "severity": prediction["severity"],
                "probability_malicious": prediction["probability_malicious"],
            }
        )

    # ------------------------------------------------------------------

    # --- Serve the built React dashboard (production / online deployment) ---
    static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

    @app.route("/")
    def serve_index():
        return send_from_directory(static_dir, "index.html")

    @app.route("/<path:path>")
    def serve_static(path):
        if path.startswith("api/"):
            return jsonify({"success": False, "error": "Endpoint not found."}), 404
        full = os.path.join(static_dir, path)
        if os.path.isfile(full):
            return send_from_directory(static_dir, path)
        return send_from_directory(static_dir, "index.html")

    @app.errorhandler(404)
    def not_found(_error):
        return jsonify({"success": False, "error": "Endpoint not found."}), 404

    @app.errorhandler(405)
    def method_not_allowed(_error):
        return jsonify({"success": False, "error": "Method not allowed."}), 405

    @app.errorhandler(500)
    def server_error(_error):
        return jsonify({"success": False, "error": "Internal server error."}), 500

    return app


# Created when running `python app.py` (not when imported by tests/tools
# that build their own app with create_app()).
app = create_app()

if __name__ == "__main__":
    print("AI-Based Real-Time Cyber Threat Detection backend")
    print(f"API running at http://{config.HOST}:{config.PORT}")
    print(f"Demo login: {config.DEMO_USERNAME} / {config.DEMO_PASSWORD}")
    print("Press CTRL+C to stop.")
    # use_reloader=False: the reloader would start the simulator twice.
    app.run(host=config.HOST, port=config.PORT, debug=False, use_reloader=False)

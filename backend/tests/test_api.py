"""API tests using Flask's test client and the standard-library unittest.

Run from the backend folder:
    python -m unittest discover -s tests -v

The tests use a temporary database and an empty model folder, so they
exercise the rule-based fallback and never touch the real database.
"""

import os
import sys
import tempfile
import time
import unittest

# Make backend modules importable when running from the backend folder.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402


class ApiTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.tmp.name, "test.db")
        model_dir = os.path.join(self.tmp.name, "model")  # empty: no model
        os.makedirs(model_dir, exist_ok=True)
        self.app = create_app(
            db_path=db_path, model_dir=model_dir, simulator_interval=0.05
        )
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        self.state = self.app.extensions["monitoring_state"]

    def tearDown(self):
        self.state.stop()
        self.tmp.cleanup()

    # ------------------------------------------------------------------
    def test_login_success_and_failure(self):
        ok = self.client.post(
            "/api/login", json={"username": "admin", "password": "admin123"}
        )
        self.assertEqual(ok.status_code, 200)
        data = ok.get_json()
        self.assertTrue(data["success"])
        self.assertTrue(data["token"])
        self.assertEqual(data["user"]["username"], "admin")
        self.assertIn("role", data["user"])

        bad = self.client.post(
            "/api/login", json={"username": "admin", "password": "wrong"}
        )
        self.assertEqual(bad.status_code, 401)
        self.assertFalse(bad.get_json()["success"])

    def test_status_shape(self):
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        for key in (
            "monitoring", "mode", "model_loaded", "model_name",
            "started_at", "events_processed", "uptime_seconds",
        ):
            self.assertIn(key, data)
        self.assertFalse(data["monitoring"])
        # Empty model folder -> honest fallback reporting.
        self.assertFalse(data["model_loaded"])

    def test_predict_normal_and_malicious(self):
        normal = self.client.post(
            "/api/predict",
            json={"features": {
                "duration": 5, "protocol_num": 6, "src_port": 51000,
                "dst_port": 443, "packet_count": 60, "byte_count": 45000,
                "syn_count": 1, "ack_count": 35, "fin_count": 1,
                "rst_count": 0, "unique_dst_ports": 1, "payload_ratio": 0.8,
            }},
        )
        self.assertEqual(normal.status_code, 200)
        data = normal.get_json()
        self.assertEqual(data["predicted_class"], "Normal")
        self.assertIn("probability_malicious", data)

        attack = self.client.post(
            "/api/predict",
            json={"features": {
                "duration": 2, "protocol_num": 6, "src_port": 51000,
                "dst_port": 445, "packet_count": 3000, "byte_count": 180000,
                "syn_count": 300, "ack_count": 20, "fin_count": 0,
                "rst_count": 80, "unique_dst_ports": 200,
                "payload_ratio": 0.05,
            }},
        )
        self.assertEqual(attack.status_code, 200)
        self.assertEqual(attack.get_json()["predicted_class"], "Malicious")

        invalid = self.client.post("/api/predict", json={"features": {}})
        self.assertEqual(invalid.status_code, 400)

    def test_alert_flow(self):
        # Feed one clearly malicious event through the real pipeline.
        event = {
            "source_ip": "192.168.1.50", "destination_ip": "192.168.1.10",
            "src_port": 51000, "dst_port": 445, "protocol": "TCP",
            "duration": 2, "packet_count": 3000, "byte_count": 180000,
            "syn_count": 300, "ack_count": 20, "fin_count": 0,
            "rst_count": 80, "unique_dst_ports": 200, "payload_ratio": 0.05,
        }
        _event_id, alert_id = self.state.process_event(event)
        self.assertIsNotNone(alert_id)

        listing = self.client.get("/api/alerts?limit=10&status=New")
        self.assertEqual(listing.status_code, 200)
        alerts = listing.get_json()["alerts"]
        self.assertEqual(len(alerts), 1)
        for key in (
            "id", "event_id", "timestamp", "source_ip", "destination_ip",
            "src_port", "dst_port", "protocol", "predicted_class",
            "confidence", "severity", "status",
        ):
            self.assertIn(key, alerts[0])

        detail = self.client.get(f"/api/alerts/{alert_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.get_json()["alert"]["id"], alert_id)

        missing = self.client.get("/api/alerts/999999")
        self.assertEqual(missing.status_code, 404)

        updated = self.client.patch(
            f"/api/alerts/{alert_id}/status", json={"status": "Acknowledged"}
        )
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.get_json()["alert"]["status"], "Acknowledged")

        invalid = self.client.patch(
            f"/api/alerts/{alert_id}/status", json={"status": "Closed"}
        )
        self.assertEqual(invalid.status_code, 400)

    def test_history_statistics_and_model(self):
        self.state.process_event({
            "source_ip": "192.168.1.20", "destination_ip": "8.8.8.8",
            "src_port": 52000, "dst_port": 53, "protocol": "UDP",
            "duration": 1, "packet_count": 10, "byte_count": 8000,
            "syn_count": 0, "ack_count": 0, "fin_count": 0,
            "rst_count": 0, "unique_dst_ports": 1, "payload_ratio": 0.7,
        })

        history = self.client.get("/api/events/history?limit=10").get_json()
        self.assertEqual(len(history["events"]), 1)
        self.assertIn("predicted_class", history["events"][0])

        stats = self.client.get("/api/statistics").get_json()
        self.assertEqual(stats["total_events"], 1)
        self.assertIn("alerts_by_severity", stats)
        self.assertIn("alerts_by_status", stats)

        model = self.client.get("/api/model").get_json()
        self.assertFalse(model["model_loaded"])
        self.assertIn("features", model)
        self.assertIn("note", model)

    def test_demo_monitoring_start_stop(self):
        started = self.client.post(
            "/api/monitoring/start", json={"mode": "demo"}
        )
        self.assertEqual(started.status_code, 200)
        self.assertTrue(started.get_json()["monitoring"])
        time.sleep(0.25)  # simulator interval is 0.05s in tests

        stopped = self.client.post("/api/monitoring/stop")
        self.assertEqual(stopped.status_code, 200)
        self.assertFalse(stopped.get_json()["monitoring"])
        self.assertGreaterEqual(stopped.get_json()["events_processed"], 1)

        invalid = self.client.post(
            "/api/monitoring/start", json={"mode": "satellite"}
        )
        self.assertEqual(invalid.status_code, 400)


if __name__ == "__main__":
    unittest.main()

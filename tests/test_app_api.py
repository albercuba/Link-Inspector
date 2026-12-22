import importlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path


class ApplicationApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.old_env = {key: os.environ.get(key) for key in (
            "PNI_INSTANCE_DIR", "PNI_DB_PATH", "PNI_PASSWORD", "PNI_SECRET_KEY", "PNI_DEMO_MODE", "PNI_BIND",
            "PNI_LIVE_STATE_PATH", "PNI_RESET_PATH"
        )}
        os.environ["PNI_INSTANCE_DIR"] = cls.temp_dir.name
        os.environ["PNI_DB_PATH"] = str(Path(cls.temp_dir.name) / "test.sqlite3")
        os.environ["PNI_PASSWORD"] = "test-password"
        os.environ["PNI_SECRET_KEY"] = "test-secret-key"
        os.environ["PNI_DEMO_MODE"] = "0"
        os.environ["PNI_BIND"] = "127.0.0.1"
        cls.live_path = Path(cls.temp_dir.name) / "live" / "state.json"
        cls.reset_path = Path(cls.temp_dir.name) / "live" / "reset.request"
        os.environ["PNI_LIVE_STATE_PATH"] = str(cls.live_path)
        os.environ["PNI_RESET_PATH"] = str(cls.reset_path)
        import app as app_module
        cls.module = importlib.reload(app_module)
        cls.module.app.config.update(TESTING=True)

    @classmethod
    def tearDownClass(cls):
        for key, value in cls.old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        cls.temp_dir.cleanup()

    def setUp(self):
        self.live_path.unlink(missing_ok=True)
        self.reset_path.unlink(missing_ok=True)
        self.client = self.module.app.test_client()
        self.csrf = self.client.get("/api/session").get_json()["csrf_token"]

    def test_homepage_omits_removed_explanatory_copy(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        for text in (
            "Understand what is connected on either side of your inline inspection point.",
            "Add physical location details to the current discovery snapshot.",
            "Records stay on this appliance. Search by switch, location, or notes.",
        ):
            with self.subTest(text=text):
                self.assertNotIn(text, html)

    def test_homepage_uses_link_inspector_branding_and_logo(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("<title>Link Inspector</title>", html)
        self.assertNotIn("Pi Network Inspector", html)
        self.assertIn("link-inspector-cube-fluent.svg", html)
        logo = Path(__file__).resolve().parents[1] / "static" / "brand" / "link-inspector-cube-fluent.svg"
        self.assertTrue(logo.is_file())
        logo_response = self.client.get("/static/brand/link-inspector-cube-fluent.svg")
        self.assertEqual(logo_response.status_code, 200)
        self.assertEqual(logo_response.mimetype, "image/svg+xml")
        logo_response.close()

    def test_database_context_closes_connection(self):
        with self.module.db_connect() as connection:
            connection.execute("SELECT 1").fetchone()
        with self.assertRaises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")

    def test_live_discovery_starts_empty_and_unknown(self):
        response = self.client.get("/api/discovery")
        self.assertEqual(response.status_code, 200)
        state = response.get_json()
        self.assertEqual(state["endpoints"], [])
        self.assertEqual(state["switch"]["confidence"], "unknown")
        self.assertFalse(state["capture"]["ready"])
        self.assertIn("capture service", state["warnings"][0].lower())

    def test_discovery_reads_capture_state_file(self):
        captured = {
            "session_id": "capture-session", "started_at_utc": "2026-12-22T11:00:00Z",
            "last_updated_utc": "2026-12-22T11:00:01Z", "bridge_state": "down",
            "capture": {"ready": True, "interfaces": {"switch0": "eth1", "edge0": "eth2"},
                        "last_packet_utc": "2026-12-22T11:00:01Z", "last_heartbeat_utc": self.module.utc_now()},
            "switch": {"name": "LAB-SW", "confidence": "observed"},
            "links": {"switch_side": {"carrier": "up"}, "edge_side": {"carrier": "down"}},
            "endpoints": [{"mac": "02:aa:bb:cc:dd:ee"}], "warnings": [],
        }
        self.live_path.parent.mkdir(parents=True, exist_ok=True)
        self.live_path.write_text(json.dumps(captured), encoding="utf-8")
        self.assertEqual(self.client.get("/api/discovery").get_json(), captured)
        status = self.client.get("/api/status").get_json()
        self.assertTrue(status["discovery_connected"])
        self.assertEqual(status["bridge_state"], "down")

    def test_discovery_marks_stale_capture_heartbeat_unready(self):
        captured = {
            "session_id": "stale-session", "started_at_utc": "2000-01-01T00:00:00Z",
            "last_updated_utc": None, "bridge_state": "down",
            "capture": {"ready": True, "interfaces": {"switch0": "eth1", "edge0": "eth2"},
                        "last_packet_utc": None, "last_heartbeat_utc": "2000-01-01T00:00:00Z"},
            "switch": {"confidence": "unknown"}, "links": {}, "endpoints": [], "warnings": [],
        }
        self.live_path.parent.mkdir(parents=True, exist_ok=True)
        self.live_path.write_text(json.dumps(captured), encoding="utf-8")
        state = self.client.get("/api/discovery").get_json()
        self.assertFalse(state["capture"]["ready"])
        self.assertTrue(any("heartbeat" in warning.lower() for warning in state["warnings"]))
        self.assertFalse(self.client.get("/api/status").get_json()["discovery_connected"])

    def test_reset_requests_capture_daemon_session_reset(self):
        login = self.client.post("/api/login", json={"password": "test-password"}, headers={"X-CSRF-Token": self.csrf})
        csrf = login.get_json()["csrf_token"]
        response = self.client.post("/api/session/reset", headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 202)
        result = response.get_json()
        self.assertTrue(result["reset_requested"])
        self.assertEqual(self.reset_path.read_text(encoding="ascii"), result["request_id"])

    def test_write_requires_authentication_and_csrf(self):
        response = self.client.post("/api/records", json={"rack": "Rack 1"}, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.client.post("/api/login", json={"password": "wrong"}, headers={"X-CSRF-Token": self.csrf}).status_code, 401)

    def test_authenticated_record_round_trips_and_exports(self):
        login = self.client.post("/api/login", json={"password": "test-password"}, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(login.status_code, 200)
        csrf = login.get_json()["csrf_token"]
        saved = self.client.post("/api/records", json={"rack": "=1+1", "notes": "lab"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(saved.status_code, 201)
        record_id = saved.get_json()["id"]
        self.assertEqual(self.client.get("/api/records").get_json()[0]["id"], record_id)
        csv_response = self.client.get("/api/export.csv")
        self.assertIn("filename=link-inspector-records.csv", csv_response.headers["Content-Disposition"])
        csv_text = csv_response.get_data(as_text=True)
        self.assertIn("'=1+1", csv_text)
        json_response = self.client.get("/api/export.json")
        self.assertIn("filename=link-inspector-records.json", json_response.headers["Content-Disposition"])
        json_export = json_response.get_json()
        self.assertEqual(json_export["records"][0]["rack"], "=1+1")

    def test_input_length_is_enforced(self):
        self.client.post("/api/login", json={"password": "test-password"}, headers={"X-CSRF-Token": self.csrf})
        csrf = self.client.get("/api/session").get_json()["csrf_token"]
        response = self.client.post("/api/records", json={"notes": "x" * 2001}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()

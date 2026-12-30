import unittest
import os

try:
    from app import app
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False

@unittest.skipUnless(HAS_FLASK, "Install requirements.txt to run HTTP integration tests")
class HttpApiTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        app.config["TESTING"] = True

    def test_home_and_status(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        self.assertIn("rag", response.get_json())
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")

    def test_languages_and_sample(self):
        self.assertEqual(self.client.get("/api/languages").status_code, 200)
        self.assertIn("code", self.client.get("/api/sample").get_json())

    def test_analyze_rejects_empty_and_accepts_valid_python(self):
        self.assertEqual(self.client.post("/api/analyze", json={}).status_code, 400)
        response = self.client.post("/api/analyze", json={"code":"def greet():\n    return 'hello'", "language":"python"})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertIn("session_id", response.get_json())

    def test_bad_json_content_is_rejected(self):
        response = self.client.post("/api/analyze", data="not-json", content_type="text/plain")
        self.assertEqual(response.status_code, 400)

    def test_report_requires_review_data(self):
        self.assertEqual(self.client.post("/api/report.json", json={}).status_code, 400)

    def test_production_auth_gate(self):
        old = {key: os.environ.get(key) for key in ("APP_ENV", "APP_ACCESS_USERNAME", "APP_ACCESS_PASSWORD")}
        try:
            os.environ["APP_ENV"] = "production"
            os.environ.pop("APP_ACCESS_USERNAME", None)
            os.environ.pop("APP_ACCESS_PASSWORD", None)
            self.assertEqual(self.client.get("/api/status").status_code, 503)
            os.environ["APP_ACCESS_USERNAME"] = "reviewer"
            os.environ["APP_ACCESS_PASSWORD"] = "test-only-password"
            self.assertEqual(self.client.get("/api/status").status_code, 401)
            response = self.client.get("/api/status", headers={"Authorization": "Basic cmV2aWV3ZXI6dGVzdC1vbmx5LXBhc3N3b3Jk"})
            self.assertEqual(response.status_code, 200)
        finally:
            for key, value in old.items():
                if value is None: os.environ.pop(key, None)
                else: os.environ[key] = value

if __name__ == "__main__":
    unittest.main()

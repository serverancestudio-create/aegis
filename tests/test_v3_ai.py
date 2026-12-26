"""v3 AI tests: online OpenAI-compatible adapter + local->online fallback."""
import http.server
import json
import os
import tempfile
import threading
import unittest

os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-v3ai-")
os.environ["AEGIS_CONFIG_DIR"] = tempfile.mkdtemp(prefix="aegis-v3aic-")


class _FakeOpenAI(http.server.BaseHTTPRequestHandler):
    seen_auth = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        _ = self.rfile.read(length)
        _FakeOpenAI.seen_auth.append(self.headers.get("Authorization", ""))
        content = json.dumps({"summary": "ok from fake online",
                              "overall_confidence": "medium",
                              "findings": []})
        body = json.dumps({"choices": [{"message": {"content": content}}]}
                          ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestOnlineAdapter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                    _FakeOpenAI)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_env_config_and_complete(self):
        os.environ["AEGIS_ONLINE_BASE"] = f"http://127.0.0.1:{self.port}"
        os.environ["AEGIS_ONLINE_KEY"] = "sk-test-123"
        os.environ["AEGIS_ONLINE_MODEL"] = "fake-model"
        try:
            from ai.online_adapter import OnlineAI
            o = OnlineAI()
            self.assertTrue(o.available())
            out = o.complete([{"role": "user", "content": "hi"}])
            self.assertIn("ok from fake online", out)
            self.assertIn("Bearer sk-test-123", _FakeOpenAI.seen_auth[-1])
        finally:
            for k in ("AEGIS_ONLINE_BASE", "AEGIS_ONLINE_KEY",
                      "AEGIS_ONLINE_MODEL"):
                os.environ.pop(k, None)

    def test_not_available_without_key(self):
        from ai.online_adapter import OnlineAI
        self.assertFalse(OnlineAI().available())


class _Bad:
    name = "bad-local"

    def complete(self, msgs, max_tokens=480):
        return "not json at all"

    def is_up(self):
        return True


class _Good:
    name = "good-online"

    def complete(self, msgs, max_tokens=480):
        return json.dumps({"summary": "fallback worked",
                           "overall_confidence": "high",
                           "findings": []})


class TestFallbackChain(unittest.TestCase):
    def test_invalid_local_output_falls_back_to_online(self):
        import ai.researcher as R
        orig = R._providers
        R._providers = lambda: [_Bad(), _Good()]
        try:
            ok, cleaned, prov = R._ask("p", 100, R.V.validate_summary)
            self.assertTrue(ok)
            self.assertEqual(prov, "good-online")
            self.assertEqual(cleaned["summary"], "fallback worked")
        finally:
            R._providers = orig

    def test_all_providers_fail(self):
        import ai.researcher as R
        orig = R._providers
        R._providers = lambda: [_Bad()]
        try:
            ok, err, prov = R._ask("p", 100, R.V.validate_summary)
            self.assertFalse(ok)
            self.assertEqual(prov, "none")
            self.assertIn("invalid output", err)
        finally:
            R._providers = orig


if __name__ == "__main__":
    unittest.main()

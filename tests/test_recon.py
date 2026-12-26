"""Recon tests against a LOCAL 127.0.0.1 test server (no external hosts)."""
import http.server
import os
import tempfile
import threading
import unittest

os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-recon-")
os.environ["AEGIS_CONFIG_DIR"] = tempfile.mkdtemp(prefix="aegis-reconc-")

from recon.http_client import GuardedFetcher  # noqa: E402
from recon.web_mapper import crawl  # noqa: E402
from scope.destination_guard import DestinationGuard  # noqa: E402
from scope.manager import ScopeManager, ScopeRule  # noqa: E402
from scope.rate_limiter import RateLimiter  # noqa: E402
from storage import repositories as repo  # noqa: E402


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        port = self.server.server_address[1]
        if self.path == "/page":
            body = (f'<html><a href="/page2">n</a>'
                    f'<a href="http://localhost:{port}/out">skip</a>'
                    '<form action="/submit" method="post">'
                    '<input name="q"></form></html>').encode()
        elif self.path == "/page2":
            body = b"<html>ok</html>"
        elif self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{port}/page")
            self.end_headers()
            return
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestGuardedRecon(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        self.pid = repo.add_program("recontest", rate_limit_rps=1000)
        repo.add_scope_rule(self.pid, "127.0.0.1", "include")
        sm = ScopeManager([ScopeRule(1, "127.0.0.1", "include")])
        self.audit = []
        self.stop = threading.Event()
        self.guard = DestinationGuard(sm, audit=lambda k, m:
                                      self.audit.append((k, m)))
        self.limiter = RateLimiter(rate_rps=1000, burst=50)
        self.fetcher = GuardedFetcher(self.guard, self.limiter,
                                      audit=lambda k, m:
                                      self.audit.append((k, m)),
                                      stop_event=self.stop)
        self.base = f"http://127.0.0.1:{self.port}"

    def test_inactive_mode_blocks(self):
        r = self.fetcher.fetch(self.base + "/page", active=False)
        self.assertFalse(r.ok)
        self.assertIn("active mode", r.blocked)

    def test_inscope_fetch_ok(self):
        r = self.fetcher.fetch(self.base + "/page", active=True)
        self.assertTrue(r.ok, r.blocked)
        self.assertEqual(r.status, 200)
        self.assertIn("/page2", r.body)

    def test_out_of_scope_host_blocked(self):
        r = self.fetcher.fetch(f"http://127.0.0.2:{self.port}/page",
                               active=True)
        self.assertFalse(r.ok)
        self.assertIn("blocked", r.blocked)

    def test_post_blocked(self):
        r = self.fetcher.fetch(self.base + "/page", method="POST",
                               active=True)
        self.assertFalse(r.ok)
        self.assertIn("GET/HEAD", r.blocked)

    def test_redirect_to_offscope_blocked(self):
        r = self.fetcher.fetch(self.base + "/redir", active=True)
        self.assertFalse(r.ok)
        self.assertIn("redirect blocked", r.blocked)

    def test_emergency_stop_blocks(self):
        self.stop.set()
        r = self.fetcher.fetch(self.base + "/page", active=True)
        self.assertFalse(r.ok)
        self.assertIn("emergency stop", r.blocked)

    def test_audit_events_recorded(self):
        self.fetcher.fetch(self.base + "/page", active=True)
        self.assertTrue(any(k == "request" for k, _ in self.audit))

    def test_crawl_is_bounded_and_records_endpoints(self):
        s = crawl(self.pid, self.base + "/page", self.fetcher,
                  active=True, max_pages=2, max_depth=1,
                  stop_event=self.stop)
        self.assertTrue(s["ok"])
        self.assertLessEqual(s["pages_fetched"], 2)
        self.assertGreaterEqual(s["skipped_offscope"], 1)
        eps = {(e["method"], e["path"]) for e in repo.list_endpoints(self.pid)}
        self.assertIn(("GET", "/page"), eps)
        self.assertIn(("POST", "/submit"), eps)
        assets = [a["value"] for a in repo.list_assets(self.pid)]
        self.assertIn("127.0.0.1", assets)


if __name__ == "__main__":
    unittest.main()

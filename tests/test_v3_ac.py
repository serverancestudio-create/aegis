"""v3 tests: active access-control comparison (role-based, local server)
and semgrep ruleset validation (20 rules)."""
import http.server
import os
import json
import shutil
import subprocess
import tempfile
import threading
import unittest

os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-v3ac-")
os.environ["AEGIS_CONFIG_DIR"] = tempfile.mkdtemp(prefix="aegis-v3acc-")

from storage import repositories as repo  # noqa: E402


class _RoleHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        if self.path == "/doc":
            if "ADMIN" in cookie:
                body = b"classified-document"
                self.send_response(200)
            else:
                body = b"denied"
                self.send_response(403)
        else:
            body = b"public-content"
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestAccessControlCompare(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                    _RoleHandler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _fetcher(self):
        from recon.http_client import GuardedFetcher
        from scope.destination_guard import DestinationGuard
        from scope.manager import ScopeManager, ScopeRule
        from scope.rate_limiter import RateLimiter
        g = DestinationGuard(
            ScopeManager([ScopeRule(1, "127.0.0.1", "include")]))
        return GuardedFetcher(g, RateLimiter(1000, 50))

    def test_gates_required(self):
        from recon.access_control import compare
        f = self._fetcher()
        with self.assertRaises(PermissionError):
            compare(1, f"http://127.0.0.1:{self.port}", ["/doc"], {}, {}, f,
                    active=False, confirmed_own_accounts=True)
        with self.assertRaises(PermissionError):
            compare(1, f"http://127.0.0.1:{self.port}", ["/doc"],
                    {"Cookie": "s=ADMIN"}, {"Cookie": "s=USER"}, f,
                    active=True, confirmed_own_accounts=False)
        with self.assertRaises(ValueError):
            compare(1, f"http://127.0.0.1:{self.port}", ["/doc"], {}, {}, f,
                    active=True, confirmed_own_accounts=True)

    def test_role_difference_creates_new_finding(self):
        from recon.access_control import compare
        pid = repo.add_program("acprog")
        f = self._fetcher()
        res = compare(pid, f"http://127.0.0.1:{self.port}",
                      ["/doc", "/public"],
                      {"Cookie": "s=ADMIN"}, {"Cookie": "s=USER"}, f,
                      active=True, confirmed_own_accounts=True)
        verdicts = {r.url.rsplit("/", 1)[-1]: r.verdict for r in res}
        self.assertEqual(verdicts["doc"], "role-access-difference")
        self.assertEqual(verdicts["public"], "identical")
        fs = repo.list_findings(pid)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["category"], "access")
        self.assertEqual(fs[0]["status"], "NEW")
        self.assertEqual(fs[0]["confidence"], "LOW")
        self.assertEqual(fs[0]["cwe"], "CWE-639")


@unittest.skipUnless(shutil.which("semgrep"), "semgrep not installed")
class TestRulesetV3(unittest.TestCase):
    def test_rules_validate_and_count(self):
        from pathlib import Path
        rules = (Path(__file__).resolve().parents[1] / "scanners" /
                 "rules" / "semgrep-local.yml")
        # `semgrep --validate` needs network access, so the rules are
        # loaded by an offline scan of an empty file instead.
        self.assertEqual(rules.read_text().count("\n  - id:"), 21)
        empty = Path(tempfile.mkdtemp()) / "empty.py"
        empty.write_text("")
        r = subprocess.run(["semgrep", "scan", "--metrics=off",
                            "--disable-version-check", "--json",
                            "--config", str(rules), str(empty)],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-400:])
        self.assertEqual(json.loads(r.stdout)["errors"], [])


if __name__ == "__main__":
    unittest.main()

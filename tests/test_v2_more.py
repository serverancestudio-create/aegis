"""Tests for v2 workflows: TaskQueue/EventBus, correlation, backup, scheduler,
web_checks analysis/fingerprint (local lab server)."""
import os
import tempfile
import threading
import unittest

os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-v2m-")
os.environ["AEGIS_CONFIG_DIR"] = tempfile.mkdtemp(prefix="aegis-v2mc-")

from core.events import EventBus  # noqa: E402
from core.task_queue import TaskQueue  # noqa: E402
from storage import repositories as repo  # noqa: E402


class TestQueueBusCorrelation(unittest.TestCase):
    def test_taskqueue_and_eventbus(self):
        bus = EventBus()
        seen = []
        bus.on("x", lambda p: seen.append(p))
        q = TaskQueue()
        q.add("t1", lambda cev: 42)
        q.add("t2", lambda cev: 1 / 0)
        out = q.run()
        self.assertEqual(out[0], ("t1", "done", 42))
        self.assertEqual(out[1][1], "failed")
        bus.emit("x", 1)
        self.assertEqual(seen, [1])

    def test_taskqueue_cancel(self):
        q = TaskQueue()
        q.cancel()
        q.add("t", lambda cev: 1)
        self.assertEqual(q.run()[0][1], "cancelled")

    def test_correlation_rules(self):
        from validation.correlation import correlate
        pid = repo.add_program("corr")
        for cat in ("secret", "crypto", "rce", "cmdi"):
            repo.add_finding(pid, title=cat, category=cat,
                             location="app.py:10")
        rules = {i["rule"] for i in correlate(pid)}
        self.assertIn("credential-handling", rules)
        self.assertIn("injection-cluster", rules)
        self.assertIn("hotspot", rules)


class TestBackupScheduler(unittest.TestCase):
    def test_backup_restore_roundtrip(self):
        from storage import backup as bk
        repo.add_program("bkprog")
        before = len(repo.list_programs())
        path = bk.backup()
        self.assertTrue(os.path.isfile(path))
        repo.add_program("after-backup")
        self.assertEqual(len(repo.list_programs()), before + 1)
        bk.restore(path)
        self.assertEqual(len(repo.list_programs()), before)

    def test_schedule_rules_and_run(self):
        from core import scheduler
        ok, msg = scheduler.add_schedule("webcheck", "/x")
        self.assertFalse(ok)
        self.assertIn("fresh human approval", msg)
        ok, sid = scheduler.add_schedule("quick_scan", "/tmp")
        self.assertTrue(ok)
        ran = []
        res = scheduler.run_due(
            executor=lambda s: ran.append(s["id"]) or {"fake": True})
        self.assertTrue(any(r["schedule_id"] == sid for r in res))
        s = [x for x in repo.list_schedules() if x["id"] == sid][0]
        self.assertTrue(s["last_run"])
        self.assertFalse(any(n["id"] == sid for n in scheduler.due_now()))


class TestWebChecks(unittest.TestCase):
    def test_insecure_headers_flagged(self):
        from recon import web_checks
        fs = web_checks.analyze(
            "https://t.example/p", 200,
            {"Content-Type": "text/html", "Server": "DemoPHP/7.4",
             "X-Powered-By": "DemoPHP/7.4",
             "Set-Cookie": "PHPSESSID=abc123"}, "<html></html>")
        rules = {f.rule for f in fs}
        for r in ("missing-hsts", "missing-nosniff", "missing-csp",
                  "missing-frame-protection", "missing-referrer-policy",
                  "server-disclosure", "cookie-flags-PHPSESSID"):
            self.assertIn(r, rules)
        cookie_f = [f for f in fs if f.rule.startswith("cookie-flags")][0]
        self.assertEqual(cookie_f.severity.value, "MEDIUM")

    def test_hardened_headers_clean(self):
        from recon import web_checks
        fs = web_checks.analyze(
            "https://t.example/p", 200,
            {"Content-Type": "text/html",
             "Strict-Transport-Security": "max-age=63072000",
             "X-Content-Type-Options": "nosniff",
             "Content-Security-Policy":
                 "default-src 'self'; frame-ancestors 'none'",
             "X-Frame-Options": "DENY",
             "Referrer-Policy": "no-referrer",
             "Permissions-Policy": "geolocation=()"}, "<html></html>")
        self.assertEqual(fs, [])

    def test_fingerprint(self):
        from recon import web_checks
        techs = dict(web_checks.fingerprint(
            {"Server": "nginx/1.25", "X-Powered-By": "PHP/8.2",
             "Set-Cookie": "PHPSESSID=zzz"},
            '<meta name="generator" content="LabCMS 1.2">'))
        self.assertIn("nginx", techs)
        self.assertIn("PHP/8.2", techs)
        self.assertIn("PHP", techs)
        self.assertIn("LabCMS 1.2", techs)

    def test_lab_server_end_to_end(self):
        from recon import web_checks
        from recon.http_client import GuardedFetcher
        from scope.destination_guard import DestinationGuard
        from scope.manager import ScopeManager, ScopeRule
        from scope.rate_limiter import RateLimiter
        from scripts.lab_server import make_server
        srv = make_server("127.0.0.1", 0)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            g = DestinationGuard(
                ScopeManager([ScopeRule(1, "127.0.0.1", "include")]))
            f = GuardedFetcher(g, RateLimiter(1000, 50))
            res = f.fetch(f"http://127.0.0.1:{port}/page", active=True)
            self.assertTrue(res.ok, res.blocked)
            fs = web_checks.analyze(res.url, res.status, res.headers,
                                    res.body)
            rules = {x.rule for x in fs}
            self.assertIn("cookie-flags-PHPSESSID", rules)
            self.assertIn("server-disclosure", rules)
            techs = dict(web_checks.fingerprint(res.headers, res.body))
            self.assertIn("LabCMS 1.2", techs)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()

"""Security hardening tests, one per fixed risk."""
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("AEGIS_DATA_DIR", tempfile.mkdtemp(prefix="aegis-p1-"))
os.environ.setdefault("AEGIS_CONFIG_DIR", tempfile.mkdtemp(prefix="aegis-p1c-"))

from core import config  # noqa: E402
from core.errors import AegisError  # noqa: E402
from core.task_queue import TaskQueue  # noqa: E402
from recon.http_client import GuardedFetcher  # noqa: E402
from recon import web_checks  # noqa: E402
from scanners.base import run_subprocess  # noqa: E402
from scope.destination_guard import DestinationGuard  # noqa: E402
from scope.manager import ScopeManager, ScopeRule  # noqa: E402
from scope.rate_limiter import RateLimiter  # noqa: E402
from security import audit_log, crypto_store, emergency, redaction  # noqa: E402
from storage import backup, database, repositories as repo  # noqa: E402


def setUpModule():
    if not Path(config.db_path()).exists():
        database.init_db(config.db_path())


def _mode(p) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


class TestP1BackupPlaintext(unittest.TestCase):
    """#1: encrypted backup must not leave a plaintext .db behind."""

    def test_no_plaintext_db_when_encrypted(self):
        if not crypto_store.available():
            self.skipTest("openssl missing")
        out = backup.backup(encrypt=True)
        self.assertTrue(out.endswith(".db.enc"), out)
        bdir = Path(out).parent
        self.assertEqual([p.name for p in bdir.glob("*.db")], [],
                         "plaintext .db leaked in backups dir")
        raw = Path(out).read_bytes()
        self.assertTrue(raw.startswith(b"AEGISM1"))
        self.assertIn(b"SQLite format", crypto_store.decrypt_bytes(raw))


class TestP1BackupAuth(unittest.TestCase):
    """#3: encrypt-then-MAC — tampering is detected before decryption."""

    def setUp(self):
        if not crypto_store.available():
            self.skipTest("openssl missing")

    def test_roundtrip_and_tamper(self):
        blob = crypto_store.encrypt_bytes(b"secret backup data")
        self.assertEqual(crypto_store.decrypt_bytes(blob), b"secret backup data")
        bad_tag = bytes([blob[8] ^ 0xFF]) + blob[9:]
        with self.assertRaises(AegisError):
            crypto_store.decrypt_bytes(bad_tag)
        bad_ct = blob[:-1] + bytes([blob[-1] ^ 0x01])
        with self.assertRaises(AegisError):
            crypto_store.decrypt_bytes(bad_ct)


class TestP1Permissions(unittest.TestCase):
    """#2: private dirs (0700), DB (0600), evidence files (0600)."""

    def test_dir_and_db_modes(self):
        if not Path(config.db_path()).exists():
            database.init_db(config.db_path())
        self.assertEqual(_mode(config.data_dir()), 0o700)
        self.assertEqual(_mode(config.evidence_dir()), 0o700)
        self.assertEqual(_mode(config.reports_dir()), 0o700)
        self.assertEqual(_mode(config.db_path()), 0o600)

    def test_evidence_file_mode(self):
        from evidence import manager as ev
        pid = repo.add_program("p1-perm-test")
        src = Path(tempfile.mkdtemp()) / "e.txt"
        src.write_text("evidence")
        before = set(config.evidence_dir().iterdir())
        ev.add_file(pid, None, str(src))
        new = sorted(set(config.evidence_dir().iterdir()) - before)
        self.assertTrue(new)
        self.assertEqual(_mode(new[-1]), 0o600)



class TestP1Redaction(unittest.TestCase):
    """#5: PEM / JWT / provider tokens / long hex are redacted."""

    def test_new_patterns(self):
        pem = ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nAAAA\n"
               "-----END RSA PRIVATE KEY-----")
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcdef123456"
        gh = "token=ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4" + "0123"
        hexk = "key " + "a1b2c3d4" * 6
        for raw, needle in ((pem, "MIIEow"), (jwt, "eyJhbGci"),
                            (gh, "ghp_"), (hexk, "a1b2c3d4")):
            out = redaction.redact_text(raw)
            self.assertNotIn(needle, out, raw)
            self.assertIn("[REDACTED", out)

    def test_plain_text_untouched(self):
        s = "GET /users?page=2 HTTP/1.1\nhello world"
        self.assertEqual(redaction.redact_text(s), s)


class TestP1AuditVisible(unittest.TestCase):
    """#8: audit failures are counted, not swallowed silently."""

    def test_failure_counter(self):
        orig = repo.audit

        def boom(*a, **k):
            raise RuntimeError("disk full")
        repo.audit = boom
        audit_log.reset_failures()
        try:
            audit_log.log("test", "will fail")
        finally:
            repo.audit = orig
        self.assertEqual(audit_log.failures(), 1)
        audit_log.reset_failures()


class TestP1SubprocessPipes(unittest.TestCase):
    """#7: >64KB output no longer deadlocks run_subprocess."""

    def test_large_output(self):
        rc, out, err = run_subprocess(
            [sys.executable, "-c", "print('x'*1_000_000)"],
            cwd=".", cancel=None, timeout=30)
        self.assertEqual(rc, 0)
        self.assertGreater(len(out), 900_000)


class TestP1EmergencyPropagation(unittest.TestCase):
    """#9: emergency stop reaches TaskQueue / RateLimiter / scheduler."""

    def tearDown(self):
        emergency.clear()

    def test_task_queue(self):
        emergency.trigger("test")
        q = TaskQueue()
        ran = []
        q.add("t", lambda ev: ran.append(1))
        res = q.run()
        self.assertEqual(res[0][1], "cancelled")
        self.assertEqual(ran, [])

    def test_rate_limiter(self):
        emergency.trigger("test")
        rl = RateLimiter(rate_rps=0.0001)
        for _ in range(3):
            rl.try_acquire("h")
        self.assertFalse(rl.acquire("h", max_wait=10))

    def test_scheduler(self):
        emergency.trigger("test")
        from core import scheduler
        called = []
        self.assertEqual(scheduler.run_due(lambda s: called.append(s)), [])
        self.assertEqual(called, [])


class TestP1DnsGuard(unittest.TestCase):
    """#4: hostname resolving to a non-public IP is blocked."""

    def _fetch(self, pattern):
        scope = ScopeManager([ScopeRule(1, pattern, "include")])
        guard = DestinationGuard(scope)
        f = GuardedFetcher(guard, RateLimiter(rate_rps=50))
        return f.fetch("http://localhost:9/", "GET", active=True)

    def test_localhost_blocked(self):
        res = self._fetch("localhost")
        self.assertFalse(res.ok)
        self.assertIn("non-public", res.blocked)

    def test_ip_literal_scope_still_works(self):
        scope = ScopeManager([ScopeRule(1, "127.0.0.1", "include")])
        f = GuardedFetcher(DestinationGuard(scope), RateLimiter(rate_rps=50))
        self.assertIsNone(f._dns_ok("http://127.0.0.1:9/"))

    def test_scope_can_opt_in_to_ip(self):
        scope = ScopeManager([ScopeRule(1, "localhost", "include"),
                              ScopeRule(2, "127.0.0.1", "include")])
        f = GuardedFetcher(DestinationGuard(scope), RateLimiter(rate_rps=50))
        self.assertIsNone(f._dns_ok("http://localhost:9/"))


class TestP1DuplicateHeaders(unittest.TestCase):
    """#10: duplicate Set-Cookie headers are preserved and analyzed."""

    def test_two_set_cookie_headers(self):
        pairs = [("Content-Type", "text/html"),
                 ("Set-Cookie", "a=1; Path=/"),
                 ("Set-Cookie", "b=2; Path=/")]
        headers = {"content-type": "text/html",
                   "set-cookie": "b=2; Path=/"}
        findings = web_checks.analyze("http://x/", 200, headers, "<html>",
                                      header_pairs=pairs)
        cookie_findings = [f for f in findings if f.rule.startswith("cookie-")]
        self.assertEqual(len(cookie_findings), 2)


class TestP1OnlineFallbackNotice(unittest.TestCase):
    """#6: online fallback is explicit and audit-logged."""

    def test_fallback_flagged(self):
        from ai import researcher

        class _Bad:
            name = "bogus-local"

            def complete(self, msgs, max_tokens=0):
                raise RuntimeError("down")

        class _Good:
            name = "fake-online"

            def complete(self, msgs, max_tokens=0):
                return "{}"

        calls = []
        orig_prov = researcher._providers
        orig_audit = repo.audit
        researcher._providers = lambda: [_Bad(), _Good()]
        repo.audit = lambda kind, msg, actor="system": calls.append(msg)
        try:
            ok, cleaned, prov = researcher._ask(
                "hi", 10, lambda d: (True, "", {"x": 1}))
        finally:
            researcher._providers = orig_prov
            repo.audit = orig_audit
        self.assertTrue(ok)
        self.assertEqual(prov, "fake-online")
        self.assertTrue(cleaned.get("online"))
        self.assertTrue(cleaned.get("fallback"))
        self.assertTrue(any("ONLINE fallback" in m for m in calls))


if __name__ == "__main__":
    unittest.main()

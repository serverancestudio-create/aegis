"""Scope & Safety engine tests: matcher, guard, redirects, rate limit."""
import unittest

from core.errors import BlockedError  # noqa: F401
from scope.destination_guard import DestinationGuard
from scope.manager import ScopeManager, ScopeRule, match_pattern
from scope.rate_limiter import RateLimiter
from scope.redirect_guard import validate_chain


def sm(*pairs):
    rules = []
    for i, (pat, kind) in enumerate(pairs):
        rules.append(ScopeRule(id=i, pattern=pat, kind=kind))
    return ScopeManager(rules)


class TestScopeMatcher(unittest.TestCase):
    def test_exact_host(self):
        m = sm(("example.com", "include"))
        self.assertTrue(m.check_url("https://example.com/a").allowed)
        self.assertTrue(m.check_url("http://example.com:8080/b").allowed)
        self.assertFalse(m.check_url("https://evil.com/").allowed)
        self.assertFalse(m.check_url("https://example.com.evil.com/").allowed)

    def test_wildcard_subdomains_only(self):
        m = sm(("*.example.com", "include"))
        self.assertTrue(m.check_url("https://api.example.com/").allowed)
        self.assertFalse(m.check_url("https://example.com/").allowed)  # apex!

    def test_exclude_wins(self):
        m = sm(("*.example.com", "include"), ("admin.example.com", "exclude"))
        self.assertFalse(m.check_url("https://admin.example.com/x").allowed)
        self.assertTrue(m.check_url("https://www.example.com/").allowed)

    def test_url_prefix_rule(self):
        m = sm(("https://example.com/app", "include"))
        self.assertTrue(m.check_url("https://example.com/app/x").allowed)
        self.assertTrue(m.check_url("https://example.com/app").allowed)
        self.assertFalse(m.check_url("https://example.com/other").allowed)
        self.assertFalse(m.check_url("http://example.com/app").allowed)

    def test_empty_scope_denies_everything(self):
        m = sm()
        d = m.check_url("https://example.com/")
        self.assertFalse(d.allowed)
        self.assertIn("no in-scope rules", d.reason)

    def test_bad_schemes_blocked(self):
        m = sm(("example.com", "include"))
        self.assertFalse(m.check_url("file:///etc/passwd").allowed)
        self.assertFalse(m.check_url("ftp://example.com/").allowed)
        self.assertFalse(m.check_url("javascript:alert(1)").allowed)


class TestDestinationGuard(unittest.TestCase):
    def setUp(self):
        self.blocked = []
        self.g = DestinationGuard(sm(("example.com", "include")),
                                  audit=lambda k, m: self.blocked.append(m))

    def test_get_allowed(self):
        self.assertTrue(self.g.check("https://example.com/", "GET").allowed)

    def test_post_blocked(self):
        d = self.g.check("https://example.com/", "POST")
        self.assertFalse(d.allowed)
        self.assertIn("GET/HEAD", d.reason)

    def test_userinfo_blocked(self):
        d = self.g.check("https://user:pass@example.com/", "GET")
        self.assertFalse(d.allowed)

    def test_denials_are_audited(self):
        self.g.check("https://evil.com/", "GET")
        self.assertTrue(any("evil.com" in b for b in self.blocked))


class TestRedirectGuard(unittest.TestCase):
    def test_chain_with_offscope_hop_blocked(self):
        g = DestinationGuard(sm(("example.com", "include")))
        ok, why, offending = validate_chain(
            g, ["https://example.com/a", "https://evil.com/b"])
        self.assertFalse(ok)
        self.assertEqual(offending, "https://evil.com/b")

    def test_chain_all_inscope_ok(self):
        g = DestinationGuard(sm(("*.example.com", "include")))
        ok, _, _ = validate_chain(
            g, ["https://a.example.com/", "https://b.example.com/"])
        self.assertTrue(ok)

    def test_too_many_hops(self):
        g = DestinationGuard(sm(("example.com", "include")))
        ok, why, _ = validate_chain(
            g, ["https://example.com/"] * 8)
        self.assertFalse(ok)


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class TestRateLimiter(unittest.TestCase):
    def test_burst_then_wait(self):
        clock = FakeClock()
        rl = RateLimiter(rate_rps=1.0, burst=2, clock=clock)
        self.assertEqual(rl.try_acquire("h"), 0.0)
        self.assertEqual(rl.try_acquire("h"), 0.0)
        wait = rl.try_acquire("h")
        self.assertAlmostEqual(wait, 1.0, places=5)  # needs 1s for next token

    def test_tokens_refill_over_time(self):
        clock = FakeClock()
        rl = RateLimiter(rate_rps=2.0, burst=1, clock=clock)
        self.assertEqual(rl.try_acquire("h"), 0.0)
        clock.t = 0.5
        self.assertEqual(rl.try_acquire("h"), 0.0)  # 0.5s * 2rps = 1 token

    def test_per_host_isolation(self):
        clock = FakeClock()
        rl = RateLimiter(rate_rps=1.0, burst=1, clock=clock)
        self.assertEqual(rl.try_acquire("a"), 0.0)
        self.assertEqual(rl.try_acquire("b"), 0.0)  # different host: free

    def test_cancel_stops_acquire(self):
        import threading
        clock = FakeClock()
        rl = RateLimiter(rate_rps=0.001, burst=1, clock=clock)
        rl.try_acquire("h")
        ev = threading.Event()
        ev.set()
        self.assertFalse(rl.acquire("h", cancel=ev, max_wait=5))


if __name__ == "__main__":
    unittest.main()

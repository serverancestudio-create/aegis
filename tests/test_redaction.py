"""Redaction tests: secrets/tokens must never survive plaintext."""
import unittest

from security.redaction import (mask_secret, redact_headers, redact_text)


class TestRedaction(unittest.TestCase):
    def test_bearer_token(self):
        t = "Authorization: Bearer abcdef1234567890xyz"
        r = redact_text(t)
        self.assertNotIn("abcdef1234567890xyz", r)
        self.assertIn("[REDACTED]", r)

    def test_cookie_header(self):
        r = redact_text("Cookie: session=SUPERSECRETSESSIONVALUE; theme=dark")
        self.assertNotIn("SUPERSECRETSESSIONVALUE", r)

    def test_password_pair(self):
        r = redact_text('password="hunter2hunter2"')
        self.assertNotIn("hunter2hunter2", r)

    def test_aws_key(self):
        r = redact_text("key is AKIAZ7XQ4WJ2MNPQ3RTA here")
        self.assertNotIn("Z7XQ4WJ2MNPQ3RTA", r)

    def test_headers_dict(self):
        h = redact_headers({"Authorization": "Bearer xxxxxxxxxxxx",
                            "X-Api-Key": "k" * 20, "Content-Type": "text/html"})
        self.assertEqual(h["Authorization"], "[REDACTED]")
        self.assertEqual(h["X-Api-Key"], "[REDACTED]")
        self.assertEqual(h["Content-Type"], "text/html")

    def test_plain_text_untouched(self):
        s = "GET /users?page=2 returned 200 with 15 items"
        self.assertEqual(redact_text(s), s)

    def test_mask_secret(self):
        m = mask_secret("sup3rs3cretpass")
        self.assertNotIn("rs3cret", m)
        self.assertEqual(mask_secret("abc"), "***")


if __name__ == "__main__":
    unittest.main()

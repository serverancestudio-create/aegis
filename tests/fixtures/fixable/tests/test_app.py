"""Tests for the fixable fixture project (must stay green after auto-fix)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app  # noqa: E402


class TestApp(unittest.TestCase):
    def test_load_config(self):
        self.assertEqual(app.load_config("a: 1"), {"a": 1})


if __name__ == "__main__":
    unittest.main()

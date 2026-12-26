"""Sandbox tests: unshare -rn must block network and allow local work."""
import shutil
import unittest

from security.sandbox import run_sandboxed, sandbox_available


class TestSandbox(unittest.TestCase):
    def test_sandbox_local_exec_works(self):
        if not sandbox_available():
            self.skipTest("unshare unavailable")
        rc, out = run_sandboxed(["python3", "-c", "print('aegis-ok')"])
        self.assertEqual(rc, 0)
        self.assertIn("aegis-ok", out)

    def test_sandbox_blocks_network(self):
        if not sandbox_available():
            self.skipTest("unshare unavailable")
        rc, out = run_sandboxed(
            ["python3", "-c",
             "import socket;socket.create_connection(('1.1.1.1',80),timeout=2)"],
            timeout=30)
        self.assertNotEqual(rc, 0, "network namespace did not block outbound")


if __name__ == "__main__":
    unittest.main()

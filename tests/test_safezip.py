"""Safe zip extraction tests."""
import os
import tempfile
import unittest
import zipfile

from security.safezip import UnsafeZipError, extract_safely


def make_zip(entries):
    fd, path = tempfile.mkstemp(suffix=".zip")
    os.close(fd)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data, mode in entries:
            zi = zipfile.ZipInfo(name)
            if mode is not None:
                zi.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(zi, data)
    return path


class TestSafeZip(unittest.TestCase):
    def setUp(self):
        self.dest = tempfile.mkdtemp(prefix="aegis-zip-")

    def test_normal_ok(self):
        z = make_zip([("p/a.txt", b"hi", None)])
        try:
            n, total = extract_safely(z, self.dest)
            self.assertEqual((n, total), (1, 2))
        finally:
            os.unlink(z)

    def test_traversal_rejected(self):
        z = make_zip([("../evil.txt", b"x", None)])
        try:
            with self.assertRaises(UnsafeZipError):
                extract_safely(z, self.dest)
        finally:
            os.unlink(z)

    def test_absolute_rejected(self):
        z = make_zip([("/etc/evil", b"x", None)])
        try:
            with self.assertRaises(UnsafeZipError):
                extract_safely(z, self.dest)
        finally:
            os.unlink(z)

    def test_symlink_rejected(self):
        z = make_zip([("link", b"/etc/passwd", 0o120777)])
        try:
            with self.assertRaises(UnsafeZipError):
                extract_safely(z, self.dest)
        finally:
            os.unlink(z)

    def test_bomb_cap(self):
        z = make_zip([("big.bin", b"A" * 200000, None)])
        try:
            with self.assertRaises(UnsafeZipError):
                extract_safely(z, self.dest, max_bytes=100000)
        finally:
            os.unlink(z)

    def test_file_count_cap(self):
        z = make_zip([(f"f{i}.txt", b"x", None) for i in range(10)])
        try:
            with self.assertRaises(UnsafeZipError):
                extract_safely(z, self.dest, max_files=5)
        finally:
            os.unlink(z)


if __name__ == "__main__":
    unittest.main()

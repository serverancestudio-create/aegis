"""AEGIS test fixture — CLEAN sample (expected: no HIGH/CRITICAL)."""
import hashlib


def get_user(conn, name):
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM users WHERE name = ?", (name,))
    return cur.fetchone()


def add(a, b):
    return a + b


def file_hash(data: bytes):
    return hashlib.sha256(data).hexdigest()

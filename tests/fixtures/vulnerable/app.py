"""AEGIS test fixture — INTENTIONALLY VULNERABLE (fake secrets only)."""
import hashlib
import pickle
import subprocess

import yaml

AWS_ACCESS_KEY_ID = "AKIAZ7XQ4WJ2MNPQ3RTA"
DB_PASSWORD = "sup3rs3cretpass"


def get_user(conn, name):
    cur = conn.cursor()
    cur.execute(f"SELECT id, name FROM users WHERE name = '{name}'")
    return cur.fetchone()


def run_backup(directory):
    cmd = f"tar czf backup.tar.gz {directory}"
    subprocess.run(cmd, shell=True)


def calculate(expr):
    return eval(expr)


def load_session(blob):
    return pickle.loads(blob)


def read_config(text):
    return yaml.load(text)


def file_hash(data: bytes):
    return hashlib.md5(data).hexdigest()


def add(a, b):
    return a + b

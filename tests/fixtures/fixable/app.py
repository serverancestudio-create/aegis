"""AEGIS fixable fixture — INTENTIONALLY VULNERABLE (fake, auto-fix E2E)."""
import yaml

DEBUG = True


def load_config(text):
    return yaml.load(text)


def search(conn, request):
    q = request.args.get("q")
    sql = f"SELECT * FROM t WHERE name = '{q}'"
    conn.cursor().execute(sql)

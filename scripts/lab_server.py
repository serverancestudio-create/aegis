"""Local educational lab server — DELIBERATELY INSECURE, 127.0.0.1 only.

Used to exercise the guarded webcheck pipeline against a known-bad local
target. Never bind this to anything other than loopback.
"""
from __future__ import annotations

import http.server
import sys


class LabHandler(http.server.BaseHTTPRequestHandler):
    server_version = "AegisLab/0.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/page":
            body = (b"<html><head>"
                    b'<meta name="generator" content="LabCMS 1.2"></head>'
                    b'<body><a href="/page2">next</a>'
                    b'<form action="/submit" method="post">'
                    b'<input name="q"></form></body></html>')
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "AegisLab/0.1")
            self.send_header("X-Powered-By", "DemoPHP/7.4")
            self.send_header("Set-Cookie", "PHPSESSID=leaked-session-id")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/page2":
            body = b"<html>ok</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/hardened":
            body = b"<html>ok</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Strict-Transport-Security", "max-age=63072000")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


def make_server(host: str = "127.0.0.1", port: int = 0):
    return http.server.ThreadingHTTPServer((host, port), LabHandler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = make_server("127.0.0.1", port)
    print(f"AEGIS lab server on http://127.0.0.1:{srv.server_address[1]}/page"
          " (insecure by design; loopback only)")
    srv.serve_forever()

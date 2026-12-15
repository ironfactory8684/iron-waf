"""Synthetic test origin. Never deploy this service to production."""
import gzip
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

seen = set()
hooks = []  # Alert webhook bodies, read back with GET /hooks from inside the test network.
lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def handle_request(self):
        path = urlsplit(self.path).path
        if path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"data: first\n\n")
            self.wfile.flush()
            time.sleep(2)
            self.wfile.write(b"data: second\n\n")
            self.wfile.flush()
            self.close_connection = True
            return
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with lock:
            marker = self.headers.get("X-Test-ID")
            if marker:
                seen.add(marker)
            if path.startswith("/seen/"):
                result = {"seen": path.removeprefix("/seen/") in seen}
            elif path == "/hook" and self.command == "POST":
                hooks.append(json.loads(body)["text"])
                result = {"ok": True}
            elif path == "/hooks":
                result = {"hooks": hooks}
            elif path.endswith("/honey"):  # A planted fake member next to a real-looking one (tests/honeytokens.txt).
                result = {"items": [{"email": "WAF-Honey-7c2e9a@example.invalid"},
                                    {"email": "someone.real@example.com", "phone": "010-1234-5678"}]}
            else:
                result = {"method": self.command, "path": self.path,
                          "size": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                          "headers": dict(self.headers)}
        data = json.dumps(result).encode()
        # Like a real origin, compress when asked: the WAF must not let that hide a honeytoken.
        zipped = path.endswith("/honey") and "gzip" in self.headers.get("Accept-Encoding", "")
        data = gzip.compress(data) if zipped else data
        self.send_response(200)
        if zipped:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Set-Cookie", "fixture=ok; Path=/; HttpOnly; SameSite=Lax")
        if path == "/big-cookie":  # Login-style response: several large Set-Cookie headers, about 12 KB.
            for name in ("access", "refresh", "legacy"):
                self.send_header("Set-Cookie", f"{name}={'b' * 4000}; Path=/; HttpOnly")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = handle_request


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()

"""Tiny HTTP server with RFC 7233 range support, used by the format tests."""
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RANGE_RE = re.compile(r"bytes=(\d*)-(\d*)$")


class RangeHandler(BaseHTTPRequestHandler):
    root = "."
    protocol_version = "HTTP/1.1"
    # set to False by tests that want to emulate a server without Range
    support_ranges = True
    fail_head = False

    def log_message(self, *args):
        pass

    def _resolve(self):
        path = self.path.split("?", 1)[0]
        path = os.path.normpath(os.path.join(self.root, path.lstrip("/")))
        if not os.path.abspath(path).startswith(os.path.abspath(self.root)):
            return None
        return path

    def _size_and_name(self):
        p = self._resolve()
        if not p or not os.path.isfile(p):
            return None, None
        return os.path.getsize(p), p

    def do_HEAD(self):
        if self.fail_head:
            self.send_error(405)
            return
        size, _ = self._size_and_name()
        if size is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()

    def do_GET(self):
        size, path = self._size_and_name()
        if size is None:
            self.send_error(404)
            return
        rng = self.headers.get("Range")
        start = end = None
        if rng and self.support_ranges:
            m = RANGE_RE.match(rng.strip())
            if m:
                a, b = m.group(1), m.group(2)
                if a == "" and b:              # suffix range
                    length = int(b)
                    start, end = max(0, size - length), size - 1
                elif a != "":
                    start = int(a)
                    end = int(b) if b else size - 1
                    end = min(end, size - 1)
        if start is None:
            self.send_response(200)
            self.send_header("Content-Length", str(size))
            self.send_header("Accept-Ranges", "bytes")
            self.end_headers()
            with open(path, "rb") as f:
                self.wfile.write(f.read())
            return
        if start >= size:
            self.send_response(416)
            self.send_header("Content-Range", f"bytes */{size}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        length = end - start + 1
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
        with open(path, "rb") as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(65536, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)


class Server:
    def __init__(self, root, support_ranges=True, fail_head=False):
        handler = type("H", (RangeHandler,), {"root": root,
                                              "support_ranges": support_ranges,
                                              "fail_head": fail_head})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.httpd.daemon_threads = True
        self.httpd.handle_error = lambda *args: None
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def url(self, name):
        return f"http://127.0.0.1:{self.port}/{name}"

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()

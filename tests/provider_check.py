"""Prove offline checks never fetch, and remote checks share a deadline."""
import http.server
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time


class Source(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append((self.path, time.monotonic()))
        if self.path.startswith("/slow"):
            self.server.stop.wait(40)
            return
        if self.path.startswith("/fail"):
            self.send_error(503)
            return
        self.send_response(200)
        self.end_headers()
        if self.path != "/empty":
            self.wfile.write(b"payload: [example.org]\n")

    def log_message(self, *args):
        pass


with tempfile.TemporaryDirectory() as d, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Source) as httpd:
    httpd.seen = []
    httpd.stop = threading.Event()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    cfg = Path(d) / "main.yaml"
    origin = f"http://127.0.0.1:{httpd.server_port}"
    config = f"""mixed-port: 0
proxy-providers:
  nodes: {{type: http, url: '{origin}/slow1', path: nodes.yaml}}
rule-providers:
  rules: {{type: http, behavior: domain, url: '{origin}/slow2', path: rules.yaml}}
"""
    cfg.write_text(config)

    def check(args, ok, marker, limit):
        start = time.monotonic()
        p = subprocess.run([sys.argv[1], "--check", cfg, *args], timeout=limit,
                           capture_output=True, env=dict(os.environ, NO_PROXY="127.0.0.1"))
        elapsed = time.monotonic() - start
        assert (p.returncode == 0) == ok and marker in p.stderr, (args, p.stderr, p.stdout)
        if not ok:
            assert not p.stdout.startswith(b"OK "), p.stdout
        assert elapsed < limit
        print(args, "rc", p.returncode, round(elapsed, 3), "s", p.stderr.decode().strip(), flush=True)

    try:
        check(["--offline"], False, b"offline", 5)
        nodes = Path(d) / "nodes.yaml"
        rules = Path(d) / "rules.yaml"
        nodes.write_text("proxies: [{name: local, type: socks5, server: 127.0.0.1, port: 1}]")
        check(["--offline"], False, b"offline", 5)
        rules.write_text("payload: [example.org]")
        check(["--offline"], True, b"", 5)
        assert httpd.seen == []
        print("PASS offline cache miss + hit, requests=0")
        nodes.unlink()
        rules.unlink()
        fast = config.replace("/slow1", "/fail").replace("/slow2", "/ok")
        cfg.write_text(fast)
        check([], False, b"no usable entries from proxy-providers", 5)
        nodes.write_text("proxies: [{name: local, type: socks5, server: 127.0.0.1, port: 1}]")
        check([], True, b"trying last cached provider", 5)
        cfg.write_text(fast.replace("/ok", "/empty"))
        check([], False, b"no usable entries from rule-providers", 5)
        rules.write_text("payload: [cached.example]")
        check([], True, b"empty rule payload", 5)
        assert rules.read_text() == "payload: [cached.example]"
        cfg.write_text(fast.replace("path: nodes.yaml", "path: nodes.yaml, filter: absent"))
        check([], False, b"no nodes match filter", 5)
        cfg.write_text("mixed-port: 0\nproxy-providers:\n"
                       "  valid: {type: file, path: nodes.yaml}\n"
                       "  lost: {type: file, path: absent.yaml}\n")
        check([], True, b"lost", 5)
        check(["--offline"], False, b"offline", 5)
        nodes.unlink()
        rules.unlink()
        cfg.write_text(config)
        print("PASS per-class outage, filtered nodes, empty download, cache and partial failure")
        for args, ok, marker, limit in [(["--check-timeout", "5"], False, b"timed out", 7),
                                        ([], False, b"download failed", 32)]:
            httpd.seen.clear()
            check(args, ok, marker, limit)
            assert sorted(p for p, _ in httpd.seen) == ["/slow1", "/slow2"], httpd.seen
            assert abs(httpd.seen[1][1]-httpd.seen[0][1]) < 2
            assert not nodes.exists() and not rules.exists()
        print("PASS concurrent proxy + rule fetch, timeout and no cache writes")
    finally:
        httpd.stop.set()
        httpd.shutdown()

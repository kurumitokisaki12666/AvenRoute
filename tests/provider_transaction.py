"""Exercise all three full-build entry points with loopback-only sources."""
from contextlib import ExitStack, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading

from relay_upload import connect

EXE = Path(sys.argv[1]).resolve()
ENV = dict(os.environ, NO_PROXY="127.0.0.1", AVENROUTE_TUN_ENABLE="0")
BASE = "mixed-port: 0\nexternal-controller: 127.0.0.1:0\n"
OLD = BASE + "rules: ['MATCH,DIRECT']\n"
NODES = b"proxies: [{name: fresh, type: socks5, server: 127.0.0.1, port: 1}]\n"
RULES = b"payload: [fresh.example]\n"


class Source(BaseHTTPRequestHandler):
    def do_GET(self):
        data = {"/nodes": NODES, "/rules": RULES}[self.path]
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@contextmanager
def live(path):
    proc = subprocess.Popen([EXE, path], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=ENV, text=True, encoding="utf8")
    try:
        mixed = int(next(s for s in proc.stdout if s.startswith("MIXED ")).rsplit(":", 1)[1])
        api = int(next(s for s in proc.stdout if s.startswith("API ")).rsplit(":", 1)[1])

        def request(reload=False):
            client = http.client.HTTPConnection("127.0.0.1", api, timeout=10)
            try:
                if reload:
                    client.request("PUT", "/configs", json.dumps({"path": str(path)}))
                else:
                    client.request("GET", "/configs")
                result = client.getresponse()
                data = result.read()
                return result.status, json.loads(data) if data else {}
            finally:
                client.close()

        yield mixed, request
    finally:
        proc.terminate()
        proc.wait(5)


def verify_direct(port):
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        sender, receiver = connect(stack, port, listener)
        sender.sendall(b"x")
        assert receiver.recv(1) == b"x"
        receiver.sendall(b"y")
        assert sender.recv(1) == b"y"


def exercise(root, url):
    cfg = root / "test.yaml"
    (root / "nodes.yaml").write_bytes(NODES)
    (root / "bad.yaml").write_text("proxies: [{name: broken, port: invalid}]")
    pc, rc = root / "p.cache", root / "r.cache"
    prior = (NODES.replace(b"fresh", b"old"), RULES.replace(b"fresh", b"old"))
    def reset():
        pc.write_bytes(prior[0])
        rc.write_bytes(prior[1])

    def intact():
        assert (pc.read_bytes(), rc.read_bytes()) == prior
        assert not list(root.glob("*.tmp"))

    p = f"good: {{type: http, url: '{url}/nodes', path: p.cache}}"
    r = f"good: {{type: http, url: '{url}/rules', path: r.cache, behavior: domain}}"
    missing = "lost: {type: file, path: missing.yaml}"
    for label, proxies, rules, ok in [
        ("proxy_missing", missing, r, False),
        ("rule_missing", p, missing, False),
        ("both_missing", missing, missing, False),
        ("partial", p + ", " + missing, r + ", " + missing, True),
        ("filtered", "p: {type: file, path: nodes.yaml, filter: absent}", r, False),
        ("all_skipped", "p: {type: file, path: bad.yaml}", r, False),
        ("malformed_definitions", "p: {}", r, False),
        ("late_policy_failure", p, r, False),
    ]:
        config = BASE + f"proxy-providers: {{{proxies}}}\nrule-providers: {{{rules}}}\n"
        if label == "late_policy_failure":
            config += "strict-routing: true\nrules: ['MATCH,unknown']\n"
        else:
            config += "rules: ['MATCH,REJECT']\n"
        marker = "unknown" if label == "late_policy_failure" else "lost" if ok else "no usable entries"
        reset()
        cfg.write_text(config)
        result = subprocess.run([EXE, "--check", cfg], capture_output=True, env=ENV, timeout=10)
        assert (result.returncode == 0) == ok and marker.encode() in result.stderr, (label, result)
        intact()
        if ok:
            with live(cfg) as (_, request):
                warnings = request()[1]["warnings"]
                assert sum("lost" in w for w in warnings) == 2, warnings
                assert (pc.read_bytes(), rc.read_bytes()) == (NODES, RULES)
            start = "ready+2warnings"
        else:
            proc = subprocess.run([EXE, cfg], capture_output=True, env=ENV, timeout=10)
            assert proc.returncode and marker.encode() in proc.stderr and not proc.stdout, (label, proc)
            intact()
            start = str(proc.returncode)

        cfg.write_text(OLD)
        reset()
        with live(cfg) as (mixed, request):
            verify_direct(mixed)
            cfg.write_text(config)
            status, data = request(True)
            assert status == (204 if ok else 400), (label, status, data)
            if ok:
                assert sum("lost" in w for w in request()[1]["warnings"]) == 2
                assert (pc.read_bytes(), rc.read_bytes()) == (NODES, RULES)
            else:
                assert marker in data["message"], data
                verify_direct(mixed)
                intact()
        effect = "new caches + warnings" if ok else "old route echoed + both caches unchanged"
        print(f"PASS {label} check={result.returncode} start={start} reload={status} {effect}")


with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Source) as srv:
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        exercise(Path(tmp), f"http://127.0.0.1:{srv.server_port}")
    finally:
        srv.shutdown()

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
        self.server.hits.append(self.path)
        data = {"/deny": b"payload: ['127.0.0.1/32']", "/allow": b"payload: ['192.0.2.1/32']",
                "/nodes": NODES, "/rules": RULES, "/bad": b"payload: [not-a-network]"}[self.path]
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


def rejected(port):
    # Test the wire result, not just the rule summary or diagnostics.
    with socket.create_connection(("127.0.0.1", port), timeout=4) as s:
        s.sendall(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
        assert s.makefile("rb").readline().split()[1] == b"403"


def semantic_checks(root, url):
    cfg, cache = root / "main.yaml", root / "good.cache"
    good = b"payload: ['127.0.0.1/32']"
    bad = root / "invalid.yaml"
    bad.write_text("payload: [not-a-network]")
    other = root / "other.yaml"
    other.write_text("payload: [example.org]")
    rules = "rules: ['RULE-SET,block,REJECT','MATCH,DIRECT']\n"
    prefix = BASE + "rule-providers:\n  block: "
    for strict in (False, True):
        for case in ("file", "http", "cached", "invalid_cache", "two_sources"):
            cache.write_bytes(good)
            cfg.write_text(prefix + "{type: file, path: good.cache, behavior: ipcidr}\n" + rules)
            with live(cfg) as (port, request):
                rejected(port)
                if case == "http":
                    cache.unlink()
                if case == "invalid_cache":
                    cache.write_bytes(bad.read_bytes())
                prior = cache.read_bytes() if cache.exists() else None
                if case in ("file", "two_sources"):
                    spec = "{type: file, path: invalid.yaml, behavior: ipcidr}\n"
                else:
                    spec = f"{{type: http, url: '{url}/bad', path: good.cache, behavior: ipcidr}}\n"
                if case == "two_sources":
                    spec += "  other: {type: file, path: other.yaml, behavior: domain}\n"
                cfg.write_text(prefix + spec + rules + f"strict-routing: {str(strict).lower()}\n")
                ok = case == "cached" and not strict
                check = subprocess.run([EXE, "--check", cfg], capture_output=True, env=ENV, timeout=10)
                assert (check.returncode == 0) == ok, (case, strict, check)
                status, data = request(True)
                assert status == (204 if ok else 400), (case, strict, status, data)
                rejected(port)
                if ok:
                    warnings = request()[1]["warnings"]
                    assert any("block" in w and "trying last cached provider" in w for w in warnings)
                    with live(cfg) as (fresh, get):
                        rejected(fresh)
                        assert any("trying last cached provider" in w for w in get()[1]["warnings"])
                else:
                    proc = subprocess.run([EXE, cfg], capture_output=True, env=ENV, timeout=10)
                    assert proc.returncode and b"block" in proc.stderr, proc
                assert (cache.read_bytes() if cache.exists() else None) == prior
                assert not list(root.glob("*.tmp"))
                print(f"PASS {case} strict={strict} check={check.returncode} reload={status} 403 preserved")
    for behavior, value in [("domain", "bad domain"), ("classical", "DOMAIN-REGEX,["),
                            ("classical", "RULE-SET,other"), ("classical", "DST-PORT,99999")]:
        bad.write_text(f"payload: ['{value}']")
        cfg.write_text(prefix + f"{{type: file, path: invalid.yaml, behavior: {behavior}}}\n" + rules)
        result = subprocess.run([EXE, "--check", cfg], capture_output=True, env=ENV, timeout=10)
        assert result.returncode and b"block" in result.stderr, (value, result)
    bad.write_text("payload: [not-a-network, '127.0.0.1/32']")
    cfg.write_text(prefix + "{type: file, path: invalid.yaml, behavior: ipcidr}\n" + rules)
    with live(cfg) as (port, request):
        rejected(port)
        assert any("block" in w and "IP-CIDR" in w for w in request()[1]["warnings"])
    (root / "directory.cache").mkdir()
    cfg.write_text(prefix + f"{{type: http, url: '{url}/rules', path: directory.cache, behavior: domain}}\n" + rules)
    with live(cfg) as (_, request):
        for reload in (False, True):
            if reload:
                assert request(True)[0] == 204
            warnings = request()[1]["warnings"]
            assert any("block" in w and "cache staging failed" in w and "stale" in w for w in warnings)
        cfg.write_text(OLD)
        assert request(True)[0] == 204 and not request()[1]["warnings"]
    print("PASS cache warning visible on startup and reload, cleared on recovery")
    print("PASS malformed domain, regex, nested set, port and mixed-validity CIDR")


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
    srv.hits = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = Path(tmp) / "switch.yaml"
        cfg.write_text(OLD)
        with live(cfg) as (mixed, request):
            for source in ["deny", "deny", "allow", "deny", "deny"]:
                cfg.write_text(BASE + "rule-providers:\n"
                               f"  shared: {{type: http, behavior: ipcidr, url: http://127.0.0.1:{srv.server_port}/{source}}}\n"
                               "rules: ['RULE-SET,shared,REJECT', 'MATCH,DIRECT']\n")
                assert request(True)[0] == 204
                (rejected if source == "deny" else verify_direct)(mixed)
                if srv.hits == ["/deny", "/allow"] and source == "deny":
                    for file in (Path(tmp) / "provider_cache").glob("*.cache"):
                        file.write_text("payload: [not-an-ip]")
            assert srv.hits == ["/deny", "/allow", "/deny"], srv.hits
            print("PASS five switches, three fetches, source isolation and corrupt cache refresh")
        semantic_checks(Path(tmp), f"http://127.0.0.1:{srv.server_port}")
        exercise(Path(tmp), f"http://127.0.0.1:{srv.server_port}")
    finally:
        srv.shutdown()

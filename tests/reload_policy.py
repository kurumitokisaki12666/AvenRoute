"""Live controller checks on disposable loopback sockets. No external services."""
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def run(exe, root):
    base = "mixed-port: 0\nexternal-controller: 127.0.0.1:0\n"
    cfg = root / "main.yaml"
    for key, octet in [("a", 1), ("b", 2)]:
        (root / (key + ".yaml")).write_text(
            f"proxies: [{{name: HK-01, type: socks5, server: 192.0.2.{octet}, port: 8080}}]\n")
    a = "a: {type: file, path: a.yaml}"
    b = "b: {type: file, path: b.yaml}"
    def profile(providers):
        return (base + "proxy-providers: {" + providers + "}\n"
                "proxy-groups: [{name: G, type: select, proxies: [HK-01, DIRECT]}]\n"
                "rules: ['DOMAIN,example.org,G', 'MATCH,DIRECT']\n")
    both = profile(b + ", " + a)
    cfg.write_text(both)
    warnings = set()
    for _ in range(20):
        res = subprocess.run([exe, "--check", cfg], capture_output=True, timeout=5, check=True)
        warnings.add(res.stderr)
    assert warnings == {b"[warn] duplicate outbound name \x60HK-01\x60 in proxy-provider \x60b\x60; kept the definition from proxy-provider \x60a\x60\n"}, warnings
    print("PASS deterministic duplicate 20/20")
    proc = subprocess.Popen([exe, cfg], stdout=subprocess.PIPE, text=True)
    try:
        mixed = int(next(x for x in proc.stdout if x.startswith("MIXED ")).rsplit(":", 1)[1])
        port = int(next(x for x in proc.stdout if x.startswith("API ")).rsplit(":", 1)[1])

        def request(path="/configs", content=None, status=200):
            con = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                if content is None:
                    con.request("GET", path)
                else:
                    cfg.write_text(content)
                    con.request("PUT", path, json.dumps({"path": str(cfg)}))
                resp = con.getresponse()
                data = resp.read()
                assert resp.status == status, (resp.status, data)
                return json.loads(data) if data else {}
            finally:
                con.close()

        def node():
            return request("/proxies")["proxies"]["HK-01"]["server"]

        assert node() == "192.0.2.1"
        assert request()["compatible-reload"] is True
        for change in ["socks-port: 0", "secret: changed", "tun: {enable: true}",
                       "dns: {enable: true, enhanced-mode: fake-ip}"]:
            request("/configs?compatible=1", profile(b) + change + "\n", 409)
            assert node() == "192.0.2.1"
        request("/configs?compatible=1", profile(b), 204)
        assert node() == "192.0.2.2"
        print("PASS compatible reload: 4 conflicts preserve policy, compatible switch 204")
        for providers, n in [(b, 2), (a, 1), (b, 2)]:
            request(content=profile(providers), status=204)
            assert node() == f"192.0.2.{n}"
            assert not request()["warnings"]
        request(content=both, status=204)
        assert node() == "192.0.2.1"
        assert "duplicate outbound" in request()["warnings"][0]
        msg = request(content="strict-routing: true\n" + both, status=400)
        assert "strict routing" in msg["message"] and "duplicate" in msg["message"]
        assert node() == "192.0.2.1"
        for content, missing in [
            (profile("gone: {type: file, path: missing.yaml}"), "proxy-providers"),
            (base + "rule-providers: {lost: {type: file, path: missing.yaml}}", "rule-providers"),
        ]:
            msg = request(content=content, status=400)
            assert "no usable entries from " + missing in msg["message"], msg
            assert node() == "192.0.2.1"
        print("PASS failed proxy/rule refresh retains live policy")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)
            with socket.create_connection(("127.0.0.1", mixed), timeout=3) as client:
                target = f"127.0.0.1:{listener.getsockname()[1]}"
                client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
                assert b"200" in client.recv(4096)
                with listener.accept()[0] as peer:
                    peer.settimeout(3)
                    client.sendall(b"ok")
                    assert peer.makefile("rb").read(2) == b"ok"
        print("PASS profiles b/a/b isolated, duplicate a wins, reload 204/400 + old route forwards")
        request(content=base + "tun: {enable: true}\n", status=204)
        assert request()["tun"] == {"enabled": False, "route-address": []}
        assert any("restart required" in w for w in request()["warnings"])
        requested = 18999 if mixed != 18999 else 19000
        request(content=base.replace("mixed-port: 0", f"mixed-port: {requested}"), status=204)
        assert request()["mixed-port"] == mixed
        assert any("mixed-port change requires a restart" in w for w in request()["warnings"])
        print("PASS tun + mixed-port restart warnings with unchanged runtime")
        request(content=base + "strict-routing: true\nrules: ['MATCH,DIRECT']", status=204)
        assert request()["strict-routing"] is True
        request(content=base, status=204)
        assert request()["strict-routing"] is False
        assert "strict-routing downgraded true -> false" in request()["warnings"]
        request(content=base, status=204)
        assert not request()["warnings"]
        print("PASS strict downgrade warning only on transition")
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def authenticated_reload(exe, root):
    from base64 import b64encode
    from smoke import receive

    base = "mixed-port: 0\nexternal-controller: 127.0.0.1:0\nrules: ['MATCH,DIRECT']\n"
    credentials = "authentication: ['user:local:test']\n"
    cfg = root / "auth.yaml"
    active = base + credentials
    cfg.write_text(active)
    proc = subprocess.Popen([exe, cfg], stdout=subprocess.PIPE, text=True)
    try:
        mixed = int(next(x for x in proc.stdout if x.startswith("MIXED ")).rsplit(":", 1)[1])
        api = int(next(x for x in proc.stdout if x.startswith("API ")).rsplit(":", 1)[1])
        for content, expected in [(base, 400), (active.replace("local:test", "new-marker"), 400),
                                  (active + "secret: new-marker\n", 400),
                                  (base + "authentication: ['new-marker']\n", 400),
                                  (active, 204)]:
            cfg.write_text(content)
            con = http.client.HTTPConnection("127.0.0.1", api, timeout=5)
            try:
                con.request("PUT", "/configs", json.dumps({"path": str(cfg)}))
                resp = con.getresponse()
                data = resp.read()
                assert resp.status == expected, resp.status
                assert b"new-marker" not in data and b"local:test" not in data
            finally:
                con.close()
            with socket.create_connection(("127.0.0.1", mixed), 5) as client:
                client.sendall(b"\x05\x01\x00")
                assert receive(client, 2) == b"\x05\xff"
        with socket.create_connection(("127.0.0.1", mixed), 5) as client:
            client.sendall(b"\x05\x01\x02")
            assert receive(client, 2) == b"\x05\x02"
            client.sendall(b"\x01\x04user\x0alocal:test")
            assert receive(client, 2) == b"\x01\x00"
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(5)
            addr = f"127.0.0.1:{listener.getsockname()[1]}"
            for authorized in [False, True]:
                with socket.create_connection(("127.0.0.1", mixed), 5) as client:
                    headers = f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n".encode()
                    if authorized:
                        headers += b"Proxy-Authorization: Basic " + b64encode(b"user:local:test") + b"\r\n"
                    client.sendall(headers + b"\r\n")
                    code = client.makefile("rb").readline().split()[1]
                    assert code == (b"200" if authorized else b"407"), code
                    if authorized:
                        with listener.accept()[0] as peer:
                            peer.settimeout(5)
                            client.sendall(b"ok")
                            assert receive(peer, 2) == b"ok"
        print("PASS SOCKS5 + HTTP authentication retained after rejected changes, no value echoed")
    finally:
        proc.terminate()
        proc.wait(timeout=5)


with tempfile.TemporaryDirectory() as tmp:
    run(sys.argv[1], Path(tmp))
    authenticated_reload(sys.argv[1], Path(tmp))

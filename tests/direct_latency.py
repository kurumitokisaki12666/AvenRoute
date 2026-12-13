"""Full-kernel loopback test. No external DNS, adapter or public network needed."""
import collections
import contextlib
import os
import pathlib
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        labels, pos = [], 12
        while data[pos]:
            end = pos + 1 + data[pos]
            labels.append(data[pos + 1:end].decode())
            pos = end
        name = ".".join(labels)
        kind = int.from_bytes(data[-4:-2], "big")
        self.server.count[name, kind] += 1
        if name == "retry.test" and kind == 1:
            if self.server.stopping.wait(0.2):
                return
        if self.server.slow or (name in ("dual.test", "guard.test", "tier.test") and kind == 28):
            if self.server.stopping.wait(0.9):
                return
        response = bytearray(data)
        response[2:4] = b"\x81\x80"
        if name != "empty.test" and (kind == 1 or name in ("guard.test", "retry.test")):
            response[7] = 1
            ip = socket.inet_pton(socket.AF_INET, "127.0.0.1") if kind == 1 else socket.inet_pton(
                socket.AF_INET6, "::ffff:127.0.0.2" if name == "retry.test" else "2001:db8::1")
            response += b"\xc0\x0c" + data[-4:] + b"\0\0\0\x1e\0" + bytes([len(ip)]) + ip
        sock.sendto(response, self.client_address)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        self.request.sendall(self.request.recv(16))


def request(port, dest, name, status=200):
    start = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), 6) as conn:
        conn.sendall(f"CONNECT {name}:{dest} HTTP/1.1\r\nHost: {name}:{dest}\r\n\r\n".encode())
        headers = conn.makefile("rb")
        line = headers.readline()
        assert line.split()[1] == str(status).encode(), (name, line)
        if status == 200:
            while headers.readline() not in (b"\r\n", b""):
                pass
            conn.sendall(b"ping")
            assert headers.read(4) == b"ping"
    elapsed = time.monotonic() - start
    print(f"{name}: {status} {elapsed*1000:.1f} ms", flush=True)
    return elapsed


def local_dns(port):
    query = bytes.fromhex("123401000001000000000000") + b"\x03raw\x04test\x00\x00\x01\x00\x01"
    start = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.sendto(query, ("127.0.0.1", port))
        reply = sock.recv(512)
    assert reply[:2] == query[:2] and reply[6:8] == b"\x00\x01"
    assert reply.endswith(socket.inet_aton("127.0.0.1"))
    elapsed = time.monotonic() - start
    print(f"raw.test DNS: {elapsed*1000:.1f} ms", flush=True)
    return elapsed


def main(exe, baseline):
    with contextlib.ExitStack() as stack:
        stopping = threading.Event()

        def serve(handler, slow=False):
            cls = socketserver.ThreadingTCPServer if handler == Echo else socketserver.ThreadingUDPServer
            server = stack.enter_context(cls(("127.0.0.1", 0), handler))
            server.count, server.slow = collections.Counter(), slow
            server.stopping = stopping
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
            return server, server.server_address[1]

        _, dest = serve(Echo)
        fast, f = serve(DNS)
        slow, s = serve(DNS, True)
        other, o = serve(DNS)
        fallback, b = serve(DNS)
        # Cancel delayed fixture replies before ExitStack closes UDP sockets.
        stack.callback(stopping.set)
        path = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory())) / "test.yaml"
        path.write_text(f"""mixed-port: 0
dns:
  enable: true
  listen: 127.0.0.1:0
  system-resolver-fallback: false
  nameserver: ["127.0.0.1:{o}"]
  fallback: ["127.0.0.1:{b}"]
  nameserver-policy:
    "retry.test": ["127.0.0.1:{f}"]
    "dual.test": ["127.0.0.1:{f}"]
    "guard.test": ["127.0.0.1:{f}"]
    "raw.test": ["127.0.0.1:{s}", "127.0.0.1:{f}"]
    "peer.test": ["127.0.0.1:{s}", "127.0.0.1:{f}"]
    "empty.test": ["127.0.0.1:{f}"]
rules:
  - DOMAIN,dual.test,DIRECT
  - DOMAIN,retry.test,DIRECT
  - DOMAIN,peer.test,DIRECT
  - IP-CIDR6,2001:db8::/32,REJECT
  - DOMAIN,guard.test,DIRECT
""" + "".join(f"  - IP-CIDR,10.{i}.0.0/16,DIRECT\n" for i in range(6)) +
                        "  - MATCH,REJECT\n", encoding="utf-8")
        with subprocess.Popen([exe, str(path)], stdout=subprocess.PIPE, text=True, encoding="utf-8",
                              env=dict(os.environ, AVENROUTE_TUN_ENABLE="0")) as proc:
            try:
                port = int(next(x for x in proc.stdout if x.startswith("MIXED ")).rsplit(":", 1)[1])
                dns_port = int(next(x for x in proc.stdout if x.startswith("DNS ")).rsplit(":", 1)[1])
                raw = local_dns(dns_port)
                dual = request(port, dest, "dual.test")
                peer = request(port, dest, "peer.test")
                request(port, dest, "dual.test")
                request(port, dest, "peer.test")
                request(port, dest, "retry.test")
                request(port, dest, "guard.test", 403)
                request(port, dest, "tier.test", 403)
                request(port, dest, "empty.test", 403)
                counts = [fast.count["empty.test", k] for k in (1, 28)]
                print("failed DNS queries A/AAAA:", counts, "off-policy queries:", sum(v for (name, k), v in other.count.items() if name != "tier.test"))
                assert not fallback.count
                assert other.count == {("tier.test", 1): 1, ("tier.test", 28): 1}, other.count
                if not baseline:
                    assert raw < 0.65, raw
                    assert dual < 0.65 and peer < 0.65, (dual, peer)
                    assert counts == [1, 1], counts
                    assert [fast.count["retry.test", k] for k in (1, 28)] == [1, 1]
                    assert fast.count["dual.test", 1] == 2, "partial result was cached"
                    assert fast.count["peer.test", 1] == 1, "complete result not cached"
                    assert slow.count["peer.test", 1] and fast.count["peer.test", 1]
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    main(sys.argv[1], "--baseline" in sys.argv)

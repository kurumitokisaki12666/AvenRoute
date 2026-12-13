"""Paired Windows loopback measurements. Save stdout as JSON Lines.

py tests/relay_metrics.py base.exe candidate.exe direct
py tests/relay_metrics.py base.exe candidate.exe idle
py tests/relay_metrics.py base.exe candidate.exe small
py tests/relay_metrics.py base.exe candidate.exe trojan --server sing-box.exe
py tests/relay_metrics.py base.exe candidate.exe hysteria2 --server sing-box.exe

Each stream uses distinct numbered 1 MiB blocks. Check exact size and SHA-256
after timing, so hashing cannot throttle a receiver. Duplex uses the time of
the slower direction for both. Run relay_upload.py separately for inline SHA.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import socket
import statistics
import struct
import subprocess
import tempfile
import threading
import time

from relay_upload import connect, rss

MIB = 1 << 20


def emit(**row):
    print(json.dumps(row), flush=True)


@contextmanager
def process(args):
    p = subprocess.Popen(args, stdout=subprocess.PIPE,
                         env=dict(os.environ, AVENROUTE_TUN_ENABLE="0"))
    try:
        yield p
    finally:
        p.terminate()
        p.wait(10)
        p.stdout.close()


@contextmanager
def loopback_server(mode, server, folder):
    if mode not in ("trojan", "hysteria2"):
        yield "rules: ['MATCH,DIRECT']"
        return
    openssl = shutil.which("openssl")
    if not openssl or not server:
        raise SystemExit("Need OpenSSL and --server path/to/sing-box.exe")
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=localhost", "-keyout", "key.pem",
                    "-out", "cert.pem"], check=True, cwd=folder, stderr=subprocess.DEVNULL)
    kind = socket.SOCK_DGRAM if mode == "hysteria2" else socket.SOCK_STREAM
    with socket.socket(type=kind) as temp:
        temp.bind(("127.0.0.1", 0))
        port = temp.getsockname()[1]
    password = os.urandom(16).hex()
    inbound = dict(type=mode, listen="127.0.0.1", listen_port=port, users=[dict(password=password)],
                   tls=dict(enabled=True, certificate_path=str(folder / "cert.pem"),
                            key_path=str(folder / "key.pem")))
    cfg = folder / "server.json"
    cfg.write_text(json.dumps(dict(log=dict(level="error"), inbounds=[inbound],
                                   outbounds=[dict(type="direct")])))
    proxy = dict(name="bench", type=mode, server="127.0.0.1", port=port, password=password,
                 sni="localhost", **{"skip-cert-verify": True})
    subprocess.run([server, "check", "-c", cfg], check=True, stdout=subprocess.DEVNULL)
    with process([server, "run", "-c", cfg]) as serving:
        time.sleep(.8)
        assert serving.poll() is None
        yield "proxies: " + json.dumps([proxy]) + "\nrules: ['MATCH,bench']"
        assert serving.poll() is None


def take(sock, target):
    left = memoryview(target)
    while left:
        count = sock.recv_into(left)
        if not count:
            raise EOFError(len(left))
        left = left[count:]
    return len(target)


def payload(seed, n):
    block = bytearray(hashlib.shake_256(seed).digest(MIB))
    for i in range(n):
        struct.pack_into("<I", block, 0, i)
        yield block


class Transfer:
    def __init__(self, n):
        self.seeds = (b"upload", b"download")
        self.dest = [bytearray(n * MIB) for _ in self.seeds]
        self.hashes = {}
        for size in {n, min(16, n)}:
            for seed in self.seeds:
                digest = hashlib.sha256()
                for block in payload(seed, size):
                    digest.update(block)
                self.hashes[size, seed] = digest.hexdigest()

    def run(self, port, listener, direction, size, *, direct):
        with ExitStack() as stack:
            c, s = connect(stack, port, listener)
            for sock in (c, s):
                sock.settimeout(60)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            indices = {"up": [0], "down": [1], "both": [0, 1]}[direction]
            started = []
            gate = threading.Barrier(2 * len(indices) + 1, timeout=10,
                                     action=lambda: started.append(time.perf_counter()))

            def write(src, seed):
                blocks = payload(seed, size)
                first = next(blocks)
                gate.wait()
                src.sendall(first)
                for block in blocks:
                    src.sendall(block)
                if direct:
                    src.shutdown(socket.SHUT_WR)

            def read(dst, buf):
                gate.wait()
                return take(dst, buf)

            with ThreadPoolExecutor(4) as pool:
                work = []
                for i in indices:
                    src, dst = (c, s) if i == 0 else (s, c)
                    buf = memoryview(self.dest[i])[:size * MIB]
                    work.append((pool.submit(write, src, self.seeds[i]),
                                 pool.submit(read, dst, buf), buf, self.seeds[i]))
                gate.wait()
                for writer, reader, _, _ in work:
                    writer.result()
                    assert reader.result() == size * MIB
                elapsed = time.perf_counter() - started[0]
            if direct:
                for i in indices:
                    dst = s if i == 0 else c
                    assert dst.recv(1) == b"", "unexpected TCP bytes after payload"
            verified = []
            for _, _, buf, seed in work:
                digest = hashlib.sha256(buf).hexdigest()
                assert digest == self.hashes[size, seed]
                verified.append(digest)
            return round(size / elapsed, 3), verified


def small(port, listener, size, sender):
    data = os.urandom(size)
    buf = bytearray(size)
    values = []
    for iteration in range(55):
        with ExitStack() as stack:
            start = time.perf_counter_ns()
            client, server = connect(stack, port, listener)
            for sock in (client, server):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            client.sendall(b"?")
            assert server.recv(1) == b"?"
            pending = sender.submit(server.sendall, data)
            assert take(client, buf) == size
            pending.result()
            ms = (time.perf_counter_ns() - start) / 1e6
            assert data == buf
            if iteration >= 5:
                values.append(round(ms, 5))
    return values


def idle(proc, port, listener, count):
    with ExitStack() as stack:
        initial = rss(proc)
        pairs = [connect(stack, port, listener) for _ in range(count)]
        time.sleep(1)
        high = rss(proc)
        for client, server in pairs:
            client.sendall(b"x")
            assert server.recv(1) == b"x"
        return dict(initial=initial, rss=high, delta=round(high-initial, 3),
                    kib=round((high-initial)*1024/count, 3))


def run(args, cfg, listener):
    results = {}
    transfer = None if args.mode in ("idle", "small") else Transfer(args.mib)
    for index in range(args.rounds):
        for exe in [args.base, args.candidate][::1 if index % 2 == 0 else -1]:
            def record(metric, values, **extra):
                emit(exe=exe.name, mode=args.mode, trial=index+1, metric=metric, raw=values, **extra)
                results.setdefault((exe.name, metric), []).extend(values)

            counts = (500, 1000) if args.mode == "idle" else (None,)
            for count in counts:
                with process([exe, cfg]) as proc:
                    port = int(next(x for x in proc.stdout if x.startswith(b"MIXED ")).rsplit(b":", 1)[1])
                    if count:
                        for key, value in idle(proc, port, listener, count).items():
                            record(f"{count}_{key}", [value])
                    elif args.mode == "small":
                        with ThreadPoolExecutor(1) as sender:
                            for kib in (1, 64, 1024):
                                record(f"{kib}KiB_ms", small(port, listener, kib*1024, sender))
                    else:
                        transfer.run(port, listener, "both", min(16, args.mib), direct=args.mode == "direct")
                        for direction in ("up", "down", "both"):
                            speed, hashes = transfer.run(port, listener, direction, args.mib, direct=args.mode == "direct")
                            record(direction, [speed], size_bytes=args.mib*MIB, sha256=hashes)
                    assert proc.poll() is None
    for (exe, metric), values in results.items():
        n = len(values)
        emit(exe=exe, mode=args.mode, metric=metric, n=n, p50=statistics.median(values),
             p95=sorted(values)[math.ceil(.95*n)-1], low=min(values), high=max(values))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("mode", choices=["direct", "idle", "small", "trojan", "hysteria2"])
    parser.add_argument("--server", type=Path)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--mib", type=int, default=256)
    options = parser.parse_args()
    if not __debug__ or options.rounds < 2 or options.mib < 1 or options.base.name == options.candidate.name:
        parser.error("Use two distinct filenames, >=2 rounds, >=1 MiB and enable assertions")
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as target:
        target.bind(("127.0.0.1", 0))
        target.listen()
        target.settimeout(15)
        config = Path(tmp) / "core.yaml"
        with loopback_server(options.mode, options.server, Path(tmp)) as policy:
            config.write_text("mixed-port: 0\nmax-connections: 1200\nstrict-routing: true\n" + policy + "\n")
            run(options, config, target)

"""Windows HTTP CONNECT: alternate builds, verify each direction, sample idle RSS."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import ctypes as ct
import hashlib
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time


def rss(proc):
    class Counters(ct.Structure):
        _fields_ = [('size', ct.c_uint32), ('faults', ct.c_uint32), ('peak', ct.c_size_t),
                    ('rss', ct.c_size_t), ('other', ct.c_size_t * 6)]
    c = Counters()
    c.size = ct.sizeof(c)
    if not ct.windll.psapi.GetProcessMemoryInfo(ct.c_void_p(int(proc._handle)), ct.byref(c), c.size):
        raise ct.WinError()
    return round(c.rss / 2**20, 2)


def connect(stack, port, listener):
    addr = f"127.0.0.1:{listener.getsockname()[1]}"
    c = stack.enter_context(socket.create_connection(("127.0.0.1", port), 10))
    c.sendall(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
    header = b""
    while not header.endswith(b"\r\n\r\n"):
        part = c.recv(1024)
        assert part
        header += part
    assert b" 200 " in header
    server = stack.enter_context(listener.accept()[0])
    server.settimeout(15)
    return c, server


def receive(s, mib):
    digest = hashlib.sha256()
    remaining = mib << 20
    while remaining:
        data = s.recv(min(remaining, 1 << 20))
        assert data
        remaining -= len(data)
        digest.update(data)
    assert s.recv(1) == b"", "unexpected TCP bytes after payload"
    return digest.digest()


CHUNK = bytes(range(256)) * 4096


def send(s, mib):
    for _ in range(mib):
        s.sendall(CHUNK)
    s.shutdown(socket.SHUT_WR)


def bench(exe, cfg, listener, memory):
    proc = subprocess.Popen([exe, cfg], stdout=subprocess.PIPE)
    try:
        port = int(next(x for x in proc.stdout if x.startswith(b"MIXED ")).rsplit(b":", 1)[1])
        if memory:
            initial = rss(proc)
            with ExitStack() as stack:
                pairs = [connect(stack, port, listener) for _ in range(1000)]
                time.sleep(1)
                high = rss(proc)
                for client, server in pairs:
                    client.sendall(b"x")
                    assert server.recv(1) == b"x"
            time.sleep(1)
            print(Path(exe).name, "1000 RSS MiB", initial, high, rss(proc), flush=True)
        with ThreadPoolExecutor(4) as pool:
            values = []
            for mib, both in [(16, False), (256, False), (256, True)]:
                digest = hashlib.sha256()
                for _ in range(mib):
                    digest.update(CHUNK)
                with ExitStack() as stack:
                    c, s = connect(stack, port, listener)
                    c.settimeout(60)
                    s.settimeout(60)
                    start = time.perf_counter()
                    readers = [pool.submit(receive, s, mib)]
                    writers = [pool.submit(send, c, mib)]
                    if both:
                        readers.append(pool.submit(receive, c, mib))
                        writers.append(pool.submit(send, s, mib))
                    for w in writers:
                        w.result()
                    for r in readers:
                        assert r.result() == digest.digest()
                    values.append(round(mib / (time.perf_counter() - start), 1))
            print(Path(exe).name, "256 MiB up / duplex per direction MiB/s", values[1:], flush=True)
            return values[1:]
    finally:
        proc.terminate()
        proc.wait(5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        cfg = Path(tmp) / "bench.yaml"
        cfg.write_text("mixed-port: 0\nmax-connections: 1200\nrules: ['MATCH,DIRECT']\n")
        samples = {exe: [] for exe in sys.argv[1:]}
        for i in range(4):
            for exe in list(samples)[::1 if i % 2 == 0 else -1]:
                samples[exe].append(bench(exe, cfg, listener, i == 0))
        for exe, values in samples.items():
            print(Path(exe).name, "median", *map(statistics.median, zip(*values)))

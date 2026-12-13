"""Windows loopback soak. Run with EXE [seconds]. No administrator access."""
from contextlib import ExitStack
import ctypes as ct
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from relay_upload import connect, rss
from smoke import receive


def sample(proc):
    handles = ct.c_ulong()
    if not ct.windll.kernel32.GetProcessHandleCount(ct.c_void_p(int(proc._handle)), ct.byref(handles)):
        raise ct.WinError()
    return rss(proc), handles.value


def socks(stack, mixed, listener):
    conn = stack.enter_context(socket.create_connection(("127.0.0.1", mixed), 5))
    conn.sendall(b"\x05\x01\x00")
    assert receive(conn, 2) == b"\x05\x00"
    conn.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" +
                 listener.getsockname()[1].to_bytes(2, "big"))
    assert receive(conn, 4) == b"\x05\x00\x00\x01"
    receive(conn, 6)
    peer = stack.enter_context(listener.accept()[0])
    peer.settimeout(5)
    return conn, peer


def exchange(pair, sequence):
    client, server = pair
    data = sequence.to_bytes(8, "big") + os.urandom(512)
    client.sendall(data)
    assert receive(server, len(data)) == data
    server.sendall(data[::-1])
    assert receive(client, len(data)) == data[::-1]


def run(exe, seconds, root):
    cfg = root / "loop.yaml"
    stop = root / "stop"
    valid = "mixed-port: 0\nexternal-controller: 127.0.0.1:0\nrules: ['MATCH,DIRECT']\n"
    bad = valid + "rule-providers: {missing: {type: file, path: absent.yaml}}\n"
    cfg.write_text(valid)
    env = dict(os.environ, AVENROUTE_TUN_ENABLE="0", AVENROUTE_STOP_FILE=str(stop))
    proc = subprocess.Popen([exe, cfg], stdout=subprocess.PIPE, env=env, text=True)
    try:
        mixed = int(next(x for x in proc.stdout if x.startswith("MIXED ")).rsplit(":", 1)[1])
        api = int(next(x for x in proc.stdout if x.startswith("API ")).rsplit(":", 1)[1])
        with ExitStack() as stack:
            listener = stack.enter_context(socket.socket())
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(5)
            held = [method(stack, mixed, listener) for method in [socks, connect] * 16]
            count = reloads = rounds = 0
            start = time.monotonic()
            next_check = start
            minute = 0
            previous = (0, 0, 0)

            def report():
                nonlocal previous, minute
                minute += 1
                delta = tuple(n - prev for n, prev in zip((count, rounds, reloads), previous))
                previous = (count, rounds, reloads)
                memory, handles = sample(proc)
                # Any incorrect response or transfer aborts the run at the assertion.
                checked = sum(delta)
                assert checked > 0
                print(f"minute={minute} elapsed={time.monotonic()-start:.2f} rss_mib={memory} "
                      f"handles={handles} long={delta[0]} short={delta[1]} "
                      f"reload_204={delta[2]//2} reload_400={delta[2]//2} "
                      f"checks_ok={checked}/{checked}", flush=True)

            while time.monotonic() - start < seconds:
                if time.monotonic() - start >= (minute + 1) * 60:
                    report()
                if time.monotonic() >= next_check:
                    for text, expected in [(bad, 400), (valid, 204)]:
                        cfg.write_text(text)
                        api_conn = http.client.HTTPConnection("127.0.0.1", api, timeout=5)
                        try:
                            api_conn.request("PUT", "/configs", json.dumps({"path": str(cfg)}))
                            response = api_conn.getresponse()
                            body = response.read()
                            assert response.status == expected, (response.status, body)
                            if expected == 400:
                                assert b"no usable entries from rule-providers" in body
                            reloads += 1
                        finally:
                            api_conn.close()
                        exchange(held[0], reloads)
                    print(f"{time.monotonic()-start:.1f}s RSS MiB, handles {sample(proc)}", flush=True)
                    next_check += 10
                for pair in held:
                    exchange(pair, count)
                    count += 1
                with ExitStack() as short:
                    exchange((socks if rounds % 2 else connect)(short, mixed, listener), count)
                rounds += 1
                time.sleep(0.1)
            if seconds >= (minute + 1) * 60:
                report()
        time.sleep(0.5)
        print(f"drained RSS MiB, handles {sample(proc)}")
        stop.touch()
        assert proc.wait(10) == 0
        print(f"PASS {time.monotonic()-start:.1f}s 32 held, {count} persistent exchanges, "
              f"{rounds} short connections, {reloads} reloads, clean exit")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(5)


if __name__ == "__main__":
    assert os.name == "nt" and __debug__
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), int(sys.argv[2]) if len(sys.argv) > 2 else 300, Path(tmp))

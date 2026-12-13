"""Real controller counters after clean close, cancellation and TCP reset."""
import http.client
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from relay_upload import connect
from smoke import receive

EXE = Path(sys.argv[1]).resolve()
BASE = "mixed-port: 0\nexternal-controller: 127.0.0.1:0\n"


@contextmanager
def launch(cfg):
    env = dict(os.environ, NO_PROXY="127.0.0.1", AVENROUTE_TUN_ENABLE="0")
    with (cfg.parent / "core.log").open("wb") as log:
        proc = subprocess.Popen([EXE, cfg], stdout=subprocess.PIPE, stderr=log, env=env)
        try:
            def port(label):
                for line in proc.stdout:
                    if line.startswith(label):
                        return int(line.rsplit(b":", 1)[1])
                raise RuntimeError((cfg.parent / "core.log").read_text("utf8"))

            mixed = port(b"MIXED ")
            api = port(b"API ")

            def request(method, path):
                conn = http.client.HTTPConnection("127.0.0.1", api, timeout=5)
                try:
                    conn.request(method, path)
                    response = conn.getresponse()
                    data = response.read()
                    return response.status, json.loads(data) if data else {}
                finally:
                    conn.close()

            yield mixed, request
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def listener(stack):
    sock = stack.enter_context(socket.socket())
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    sock.settimeout(4)
    return sock


with tempfile.TemporaryDirectory() as tmp:
    cfg = Path(tmp) / "main.yaml"
    cfg.write_text(BASE + "rules: ['MATCH,DIRECT']\n")
    with launch(cfg) as (port, api):
        def totals():
            status, snap = api("GET", "/connections")
            assert status == 200
            return snap["uploadTotal"], snap["downloadTotal"], len(snap["connections"])

        for how in ("normal", "cancel", "reset"):
            with ExitStack() as stack:
                client, server = connect(stack, port, listener(stack))
                payload = bytes(range(256)) * 256
                before = totals()
                client.sendall(payload)
                assert receive(server, len(payload)) == payload
                server.sendall(payload[::-1])
                assert receive(client, len(payload)) == payload[::-1]
                active = totals()
                if how == "normal":
                    client.shutdown(socket.SHUT_WR)
                    assert server.recv(1) == b""
                    server.shutdown(socket.SHUT_WR)
                    assert client.recv(1) == b""
                elif how == "cancel":
                    assert api("DELETE", "/connections")[0] == 204
                    assert client.recv(1) == b""
                else:
                    linger = struct.pack("HH" if os.name == "nt" else "ii", 1, 0)
                    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
                    client.close()
            want = (before[0] + len(payload), before[1] + len(payload), 0)
            deadline = time.monotonic() + 4
            while totals() != want and time.monotonic() < deadline:
                time.sleep(.02)
            assert totals() == want and active[2] == 1, (how, before, active, totals())
            assert api("DELETE", "/connections")[0] == 204 and totals() == want
            print("PASS", how, "settled once", want)

"""Non-admin Windows check. The child must stop at the live-owner check before adapter operations."""
import ctypes
import time
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import zipfile


def verify_filename(path, version):
    label = version
    if os.environ.get("GITHUB_REF_TYPE") == "tag":
        tag = os.environ["GITHUB_REF_NAME"]
        assert tag.startswith("v"), "tag must start with v"
        label = tag[1:]
    expected = f"AvenRoute-{label}-windows-x86_64.zip"
    assert path.name == expected, f"expected {expected}, got {path.name}"


def test(path):
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(path) as archive:
        root = Path(tmp)
        assert len(archive.namelist()) == 10
        assert set(archive.namelist()) == {
            "LICENSE", "README.md", "CHANGELOG.md", "WINDOWS-TUN.md", "wintun.dll",
            "WINTUN-LICENSE.txt", "AvenRoute.exe", "avenroute.example.toml",
            "avenroute.example.yaml", "SHA256SUMS.txt"}
        payload = sorted(set(archive.namelist()) - {"SHA256SUMS.txt"})
        expected = "".join(f"{hashlib.sha256(archive.read(name)).hexdigest()}  {name}\n"
                           for name in payload)
        assert archive.read("SHA256SUMS.txt") == expected.encode("ascii"), "wrong package checksums"
        exe = root / "AvenRoute.exe"
        dll = root / "wintun.dll"
        exe.write_bytes(archive.read(exe.name))
        data = archive.read(dll.name)
        assert hashlib.sha256(data).hexdigest() == "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
        version = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf8"))["package"]["version"]
        verify_filename(path, version)
        assert subprocess.check_output([exe, "--version"], text=True).strip() == f"AvenRoute {version}"
        for name in ("avenroute.example.toml", "avenroute.example.yaml"):
            config = root / name
            config.write_bytes(archive.read(name))
            result = subprocess.run([exe, "--check", config, "--offline"], capture_output=True, timeout=10)
            assert result.returncode == 0 and b"(0 warnings)" in result.stdout, result
            print(name, result.stdout.decode().strip())
        journal = root / "tun-routes.json"
        times = [ctypes.c_uint64() for _ in range(4)]
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.GetCurrentProcess.restype = ctypes.c_void_p
        assert api.GetProcessTimes(ctypes.c_void_p(api.GetCurrentProcess()),
                                   *(ctypes.byref(value) for value in times))
        record = json.dumps(dict(pid=os.getpid(), timestamp=int(time.time()),
                                 created=times[0].value, name="TestOnlyNoAdapter",
                                 index=0, guid="0", routes=[])).encode()
        journal.write_bytes(record)
        for present in (False, True):
            if present:
                dll.write_bytes(data)
            result = subprocess.run([exe, "--recover-tun"], cwd=root, capture_output=True, timeout=5)
            out = result.stdout
            assert result.returncode != 0 and out.startswith(b"TUN-RECOVERED-FAILED"), result
            assert (b"TUN owner still running" in out) == present, out
            assert journal.read_bytes() == record
            print("PASS DLL present =", present, out.decode(errors="replace").strip())
        legacy = json.loads(record)
        del legacy["created"]
        for stale in (False, True):
            if stale:
                legacy["timestamp"] = 1
            journal.write_text(json.dumps(legacy))
            result = subprocess.run([exe, "--recover-tun"], cwd=root, capture_output=True, timeout=5)
            if stale:
                assert result.returncode == 0 and result.stdout.strip() == b"TUN-RECOVERED 0"
                assert not journal.exists()
            else:
                assert result.returncode != 0 and b"TUN owner still running" in result.stdout
                assert json.loads(journal.read_bytes()) == legacy
        print("PASS legacy live owner and reused PID distinguished")
        print("PASS package DLL loaded, live owner refused, journal intact, no adapter requested")


if __name__ == "__main__":
    test(Path(sys.argv[1]))

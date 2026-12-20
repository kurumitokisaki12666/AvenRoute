"""Package from an explicit allowlist. Verify both the vendor archive and amd64 binary."""
import argparse
import hashlib
import io
from pathlib import Path
import re
import subprocess
import urllib.request
import zipfile

URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
ARCHIVE = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
DLL = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
EXE = Path("target/release/AvenRoute.exe")


def verified(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Wintun SHA-256 mismatch")
    return data


def package(destination, driver):
    with zipfile.ZipFile(io.BytesIO(verified(driver, ARCHIVE))) as source:
        files = {"wintun.dll": verified(source.read("wintun/bin/amd64/wintun.dll"), DLL),
                 "WINTUN-LICENSE.txt": source.read("wintun/LICENSE.txt")}
    for path in (EXE, Path("LICENSE"), Path("README.md"), Path("CHANGELOG.md"), Path("WINDOWS-TUN.md"),
                 Path("avenroute.example.yaml"), Path("avenroute.example.toml")):
        files[path.name] = path.read_bytes()
    version = subprocess.check_output([EXE, "--version"], text=True).strip()
    if not re.fullmatch(r"AvenRoute [0-9]+\.[0-9]+\.[0-9]+(?:[-+][\w.-]+)?", version):
        raise ValueError("Unexpected version")
    files["SHA256SUMS.txt"] = "".join(
        f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files)
    ).encode("ascii")
    with zipfile.ZipFile(destination, "x", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    with zipfile.ZipFile(destination) as archive:
        if archive.namelist() != list(files) or any(archive.read(n) != b for n, b in files.items()):
            raise ValueError("Archive verification failed")
    print(f"PASS {version}, {len(files)} verified files, Wintun amd64 {DLL}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("destination")
    cli.add_argument("--driver-zip", type=Path)
    args = cli.parse_args()
    if args.driver_zip:
        data = args.driver_zip.read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=30) as response:
            data = response.read(4 << 20)
    package(args.destination, data)

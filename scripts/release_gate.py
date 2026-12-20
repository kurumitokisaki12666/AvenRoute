"""Validate release identity before tag builds. No write permissions required."""
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib


NUMERIC = r"(?:0|[1-9][0-9]*)"
VERSION = rf"{NUMERIC}(?:\.{NUMERIC}){{2}}(?:\+win\.[0-9]{{3}})?"


def channel(version, tag):
    # Preserve the exact build identity, with RC before the SemVer metadata.
    if not re.fullmatch(VERSION, version):
        raise ValueError("expected X.Y.Z with optional +win.NNN")
    if tag == "v" + version:
        return "stable"
    base, plus, build = version.partition("+")
    suffix = plus + build
    if re.fullmatch("v" + re.escape(base) + r"-rc\.[1-9][0-9]*" + re.escape(suffix), tag):
        return "rc"
    raise ValueError(f"tag must be v{version} or v{base}-rc.N{suffix} (N >= 1)")


def verify(version, tag, head, main, tagged, runs):
    kind = channel(version, tag)
    if not re.fullmatch("[0-9a-f]{40}", head) or head != main or head != tagged:
        raise ValueError("checkout, remote tag and current main must identify the same commit")
    pushes = [r for r in runs if r["head_sha"] == head and r["head_branch"] == "main"
              and r["event"] == "push" and r["path"] == ".github/workflows/build.yml"]
    if not pushes or max(pushes, key=lambda r: r["id"])["conclusion"] != "success":
        raise ValueError("latest build.yml push run on this main SHA must succeed first")
    return kind


def check_remote():
    repo = os.environ["GITHUB_REPOSITORY"]
    tag = os.environ["GITHUB_REF_NAME"]
    version = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf8"))["package"]["version"]
    channel(version, tag)

    def get(endpoint):
        return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{endpoint}"]))

    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if head != os.environ["GITHUB_SHA"]:
        raise ValueError("checkout does not match triggering SHA")
    main = get("commits/heads/main")["sha"]
    tagged = get(f"commits/tags/{tag}")["sha"]
    runs = get(f"actions/workflows/build.yml/runs?branch=main&event=push&head_sha={head}")["workflow_runs"]
    kind = verify(version, tag, head, main, tagged, runs)
    print(f"Verified {tag} ({kind}) on main {head}, engine {version}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as out:
        print(f"prerelease={str(kind == 'rc').lower()}", file=out)
        print(f"version={version}", file=out)


if __name__ == "__main__":
    check_remote()

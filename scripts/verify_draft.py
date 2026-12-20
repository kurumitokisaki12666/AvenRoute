"""Check the reviewed draft, its tagged build, notes and downloaded assets."""
import hashlib
import json
import os
from pathlib import Path
import re
from release_gate import VERSION
import subprocess
import sys


def gh(*args):
    return json.loads(subprocess.check_output(["gh", *args], text=True, encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_files(folder, release, expected):
    files = {p.name: p for p in folder.iterdir()}
    require("SHA256SUMS.txt" in files, "missing checksum file")
    sums = files.pop("SHA256SUMS.txt")
    require(digest(sums) == expected, "unreviewed checksum file")
    remote = {a["name"]: a["digest"] for a in release["assets"]}
    require(set(remote) == set(files) | {sums.name}, "asset set changed")
    require(remote[sums.name] == "sha256:" + expected, "remote checksum file changed")
    lines = sums.read_text("ascii").splitlines()
    require(len(lines) == len(files), "incorrect checksum count")
    notes = release["body"].splitlines()
    for name, path in files.items():
        value = digest(path)
        line = f"{value}  {name}"
        require(line in lines and line in notes, f"missing or incorrect checksum for {name}")
        require(remote[name] == "sha256:" + value, f"remote digest changed for {name}")
        print(line)


def main(folder):
    tag, expected = os.environ["TAG"], os.environ["SUMS_SHA256"]
    require(re.fullmatch("v" + VERSION, tag, re.ASCII), "expected a stable version tag")
    require(re.fullmatch("[0-9a-f]{64}", expected), "expected lowercase SHA-256")
    repo = os.environ["GITHUB_REPOSITORY"]
    branch = gh("api", f"repos/{repo}/branches/main")
    require(branch["protected"] and branch["commit"]["sha"] == os.environ["GITHUB_SHA"],
            "dispatch from the current protected main")
    sha = gh("api", f"repos/{repo}/commits/tags/{tag}")["sha"]
    require(sha == branch["commit"]["sha"], "tag must still identify current main")
    subprocess.run(["git", "merge-base", "--is-ancestor", sha, "HEAD"], check=True)
    runs = gh("api", f"repos/{repo}/actions/workflows/build.yml/runs?head_sha={sha}&event=push")
    for ref in (tag, "main"):
        builds = [r for r in runs["workflow_runs"] if r["head_branch"] == ref and r["head_sha"] == sha]
        require(builds and max(builds, key=lambda r: r["id"])["conclusion"] == "success",
                f"missing successful build on {ref} at {sha}")
    release = gh("release", "view", tag, "--repo", repo, "--json", "databaseId")
    draft = gh("api", f"repos/{repo}/releases/{release['databaseId']}")
    require(draft["draft"] and not draft["prerelease"] and draft["tag_name"] == tag,
            "expected a stable draft")
    require(sha in draft["body"] and "unsigned" in draft["body"].lower(),
            "include the full source SHA and unsigned Windows notice")
    require((folder / f"AvenRoute-{tag[1:]}-windows-x86_64.zip").is_file(), "missing Windows archive")
    check_files(folder, draft, expected)
    print(f"Verified draft {draft['id']} for {tag} at {sha}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))

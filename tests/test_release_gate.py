"""Offline policy checks. No refs or GitHub objects are created."""
from pathlib import Path
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from windows_package import verify_filename

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from release_gate import channel, check_remote, verify


class ReleaseGate(unittest.TestCase):
    version = "0.2.1"
    tag = "v0.2.1"
    head = "c" * 40
    success = dict(id=1, head_sha=head, head_branch="main", event="push",
               path=".github/workflows/build.yml", conclusion="success")

    def test_exact_channels(self):
        for tag, expected in [(self.tag, "stable"), (self.tag + "-rc.12", "rc")]:
            self.assertEqual(verify(self.version, tag, self.head, self.head, self.head,
                                    [self.success]), expected)

    def test_tag_job_exports_channel_and_binary_version(self):
        for suffix, flag in [("", "false"), ("-rc.2", "true")]:
            with tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "outputs"
                env = dict(GITHUB_OUTPUT=str(output), GITHUB_REPOSITORY="test/core",
                           GITHUB_REF_NAME=self.tag + suffix, GITHUB_SHA=self.head)
                ref = json.dumps({"sha": self.head})
                runs = json.dumps({"workflow_runs": [self.success]})
                with patch.dict(os.environ, env), patch("pathlib.Path.read_text",
                        return_value='[package]\nversion = "0.2.1"'), patch(
                        "subprocess.check_output", side_effect=[self.head, ref, ref, runs]) as api:
                    check_remote()
                self.assertEqual(output.read_text().splitlines(),
                                 [f"prerelease={flag}", "version=0.2.1"])
                calls = [args[0][0][-1] for args in api.call_args_list]
                self.assertEqual(calls[1], "repos/test/core/commits/heads/main")
                self.assertEqual(calls[2], "repos/test/core/commits/tags/" + self.tag + suffix)
                self.assertIn("event=push&head_sha=" + self.head, calls[3])

    def test_offline_tag_matrix(self):
        # Every row runs the actual check_remote entry point. The REST replies
        # and git SHA are synthetic, but GITHUB_OUTPUT is a real temporary file.
        cases = [
            ("0.4.5+win.077", "v0.4.5+win.077", "false"),
            ("0.4.5+win.077", "v0.4.5-rc.1+win.077", "true"),
            ("0.4.5+win.077", "v0.4.5", None),
            ("0.4.5+win.077", "v0.4.5+win.076", None),
            ("0.4.5+win.077", "v0.4.5+win.077-rc.1", None),
            ("0.4.5+win.077", "v0.4.5-rc.0+win.077", None),
            ("0.4.5+win.77", "v0.4.5+win.77", None),
            ("0.4.5+win.077.extra", "v0.4.5+win.077.extra", None),
            ("0.4.5", "v0.4.5+win.077", None),
            ("0.2.1", "v0.2.1", "false"),
            ("0.2.1", "v0.2.1-rc.1", "true"),
            ("0.2.1", "v0.2.1-rc.0", None),
            ("0.2.1", "v0.2.1-rc.01", None),
            ("0.2.1", "v0.2.1-beta", None),
            ("0.2.1", "v0.2.2", None),
            ("0.2.1", "v0.2.1-rc.2.extra", None),
            ("0.2.1", "v0x2x1-rc.3", None),
            ("0.3.1", "v0.3.1", "false"),
            ("0.3.1", "v0.3.0", None),
            ("0.3.1", "v0.3.1-rc.1", "true"),
            ("0.2.3", "v0.2.3", "false"),
            ("0.2.3", "v0.2.3-rc.1", "true"),
            ("0.2.3", "v0.2.2", None),
            ("0.2.2", "v0.2.2", "false"),
            ("0.2.2", "v0.2.2-rc.1", "true"),
            ("0.2.2", "v0.2.1", None),
        ]
        for version, tag, expected in cases:
            with self.subTest(tag=tag, version=version), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "output"
                out.touch()
                env = dict(GITHUB_OUTPUT=str(out), GITHUB_REPOSITORY="test/core",
                           GITHUB_REF_NAME=tag, GITHUB_SHA=self.head)
                refs = {"sha": self.head}
                replies = {
                    "repos/test/core/commits/heads/main": refs,
                    f"repos/test/core/commits/tags/{tag}": refs,
                    f"repos/test/core/actions/workflows/build.yml/runs?branch=main&event=push&head_sha={self.head}":
                        {"workflow_runs": [self.success]},
                }

                def offline(command, **kwargs):
                    if command == ["git", "rev-parse", "HEAD"]:
                        return self.head
                    self.assertEqual(command[:2], ["gh", "api"])
                    return json.dumps(replies[command[2]]).encode()

                with patch.dict(os.environ, env), patch("pathlib.Path.read_text",
                        return_value=f'[package]\nversion = "{version}"'), patch(
                        "subprocess.check_output", side_effect=offline) as api:
                    if expected is None:
                        with self.assertRaises(ValueError):
                            check_remote()
                        api.assert_not_called()
                    else:
                        check_remote()
                        self.assertEqual(api.call_count, 4)
                rows = out.read_text().splitlines()
                if expected is None:
                    self.assertEqual(rows, [])
                    print(f"REJECT cargo={version} tag={tag} no outputs")
                else:
                    self.assertEqual(rows, [f"prerelease={expected}", f"version={version}"])
                    print(f"ACCEPT cargo={version} tag={tag} prerelease={expected} "
                          f"TAG_VERSION={version} AvenRoute-{tag[1:]}-windows-x86_64.zip")

    def test_refuse_ambiguous_versions(self):
        for tag in ("v0.2.2", "v0.2.10", "0.2.1", "v0.2.1-beta", "v0.2.1-rc",
                    "v0.2.1-rc.0", "v0.2.1-rc.01", "v0.2.1-rc.2.extra", "v0x2x1-rc.3"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                channel(self.version, tag)

    def test_windows_package_requires_full_label(self):
        stable = Path("AvenRoute-0.2.2-windows-x86_64.zip")
        rc = Path("AvenRoute-0.2.2-rc.1-windows-x86_64.zip")
        for kind, ref, good, bad in [
            ("branch", "fix/0.2.2-relay-memory", stable, rc),
            ("tag", "v0.2.2", stable, rc),
            ("tag", "v0.2.2-rc.1", rc, stable),
        ]:
            with self.subTest(ref=ref), patch.dict(os.environ, GITHUB_REF_TYPE=kind, GITHUB_REF_NAME=ref):
                verify_filename(good, "0.2.2")
                with self.assertRaises(AssertionError):
                    verify_filename(bad, "0.2.2")

    def test_refuse_divergence(self):
        for position in range(3):
            shas = [self.head] * 3
            shas[position] = "b" * 40
            with self.assertRaises(ValueError):
                verify(self.version, self.tag, *shas, [self.success])

    def test_require_latest_main_push_success(self):
        for changes in [dict(head_sha="b" * 40), dict(head_branch="fix"),
                        dict(path="unrelated.yml"), dict(event="workflow_dispatch"),
                        dict(conclusion="failure"), dict(conclusion=None)]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                verify(self.version, self.tag, self.head, self.head, self.head,
                       [dict(self.success, **changes)])
        for runs in [[], [self.success, dict(self.success, id=2, conclusion="failure")]]:
            with self.assertRaises(ValueError):
                verify(self.version, self.tag, self.head, self.head, self.head, runs)


if __name__ == "__main__":
    unittest.main(verbosity=2)

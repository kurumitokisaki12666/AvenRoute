"""Offline policy checks. No refs or GitHub objects are created."""
from pathlib import Path
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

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

    def test_refuse_ambiguous_versions(self):
        for tag in ("v0.2.2", "v0.2.10", "0.2.1", "v0.2.1-beta", "v0.2.1-rc",
                    "v0.2.1-rc.0", "v0.2.1-rc.01", "v0.2.1-rc.2.extra", "v0x2x1-rc.3"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                channel(self.version, tag)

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

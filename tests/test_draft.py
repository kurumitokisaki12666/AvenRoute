import sys
from pathlib import Path
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from verify_draft import check_files, digest


class DraftTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.asset = self.root / "kernel.zip"
        self.asset.write_bytes(b"test")
        self.sums = self.root / "SHA256SUMS.txt"
        line = f"{digest(self.asset)}  {self.asset.name}"
        self.sums.write_text(line + "\n", encoding="ascii")
        self.expected = digest(self.sums)
        self.release = dict(body=line, assets=[
            dict(name=p.name, digest="sha256:" + digest(p)) for p in (self.asset, self.sums)
        ])

    def check(self):
        check_files(self.root, self.release, self.expected)

    def test_verified(self):
        self.check()

    def test_changed_asset(self):
        self.asset.write_bytes(b"other")
        self.assertRaisesRegex(ValueError, "incorrect checksum", self.check)

    def test_replaced_manifest(self):
        self.sums.write_text("replaced")
        self.assertRaisesRegex(ValueError, "unreviewed", self.check)

    def test_remote_change(self):
        self.release["assets"][0]["digest"] = "sha256:" + "0" * 64
        self.assertRaisesRegex(ValueError, "remote digest", self.check)

    def test_unrelated_file_in_download_directory(self):
        (self.root / "icon.svg").write_bytes(b"unrelated")
        self.assertRaisesRegex(ValueError, "asset set", self.check)

    def test_omitted_asset(self):
        self.release["assets"].pop()
        self.assertRaisesRegex(ValueError, "asset set", self.check)

    def test_stale_notes(self):
        self.release["body"] = "old"
        self.assertRaisesRegex(ValueError, "incorrect checksum", self.check)


if __name__ == "__main__":
    unittest.main()

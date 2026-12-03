from pathlib import Path
import tempfile
import unittest

from tools.upload_release import require_draft, upload_assets


class ReleaseUploadTests(unittest.TestCase):
    def test_published_or_unknown_release_is_rejected(self):
        require_draft({'isDraft': True})
        for release in [{'isDraft': False}, {}, {'isDraft': 'true'}]:
            with self.subTest(release=release), self.assertRaisesRegex(ValueError, 'draft release'):
                require_draft(release)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.assets = self.root / "assets"
        self.assets.mkdir()
        (self.assets / "new.zip").write_bytes(b"new bytes")
        (self.assets / "same.jar").write_bytes(b"same bytes")
        self.remote = {"same.jar": b"same bytes"}
        self.uploaded = []

    def tearDown(self):
        self.tmp.cleanup()

    def list_assets(self, repo, tag):
        return set(self.remote)

    def download_asset(self, repo, tag, name, destination):
        path = destination / name
        path.write_bytes(self.remote[name])
        return path

    def upload(self, repo, tag, files):
        for file in files:
            self.uploaded.append(file.name)
            self.remote[file.name] = file.read_bytes()

    def test_skips_identical_and_uploads_missing_assets(self):
        skipped = upload_assets("org/repo", "v1.0.0", self.assets, self.list_assets, self.download_asset, self.upload)
        self.assertEqual(skipped, ["same.jar"])
        self.assertEqual(self.uploaded, ["new.zip"])

    def test_conflicting_existing_asset_aborts_before_upload(self):
        self.remote["same.jar"] = b"different bytes"
        with self.assertRaisesRegex(ValueError, "different bytes"):
            upload_assets("org/repo", "v1.0.0", self.assets, self.list_assets, self.download_asset, self.upload)
        self.assertEqual(self.uploaded, [])

    def test_download_errors_are_not_ignored(self):
        def missing(repo, tag, name, destination):
            return destination / "missing"
        with self.assertRaisesRegex(ValueError, "could not retrieve"):
            upload_assets("org/repo", "v1.0.0", self.assets, self.list_assets, missing, self.upload)


if __name__ == "__main__":
    unittest.main()

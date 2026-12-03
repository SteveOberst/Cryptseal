"""Check release version identity across SemVer, Python metadata and packages."""
from pathlib import Path
import re
import sys
import tempfile
import tomllib
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from release_version import parse, python_version, read_version
from package_release import check_wheel

ROOT = Path(__file__).resolve().parents[1]


class ReleaseVersionTests(unittest.TestCase):
    def test_beta_and_stable_mappings(self):
        for release, python in [('0.1.0-beta.1', '0.1.0b1'), ('1.2.3', '1.2.3'),
                                ('1.2.3-alpha.2', '1.2.3a2'), ('1.2.3-rc.1', '1.2.3rc1')]:
            self.assertEqual(python_version(release), python)
            self.assertEqual(parse(release)['base'], release.split('-')[0])
        for invalid in ['v0.1.0', '01.1.0', '0.1', '0.1.0-beta', '0.1.0-beta.01', '0.1.0\n']:
            with self.subTest(version=invalid), self.assertRaises(ValueError):
                parse(invalid)

    def test_python_metadata_captures_prerelease_suffix(self):
        config = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        pattern = config['tool']['scikit-build']['metadata']['version']['regex']
        version = read_version()
        self.assertEqual(re.search(pattern, version + '\n')['value'], version)
        self.assertEqual(re.search(pattern, '0.1.0-beta.1\n')['value'], '0.1.0-beta.1')

    def test_beta_wheel_cannot_be_substituted_with_stable_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            beta = directory / 'cryptseal-0.1.0b1-py3-none-win_amd64.whl'
            with zipfile.ZipFile(beta, 'w') as archive:
                archive.writestr('cryptseal/cryptseal.dll', b'production-library')
            check_wheel(beta, '0.1.0-beta.1')
            with self.assertRaisesRegex(ValueError, 'version/name mismatch'):
                check_wheel(beta, '0.1.0')
            stable = directory / 'cryptseal-0.1.0-py3-none-win_amd64.whl'
            stable.write_bytes(beta.read_bytes())
            with self.assertRaisesRegex(ValueError, 'version/name mismatch'):
                check_wheel(stable, '0.1.0-beta.1')

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
SPEC = importlib.util.spec_from_file_location("package_release", ROOT / "tools" / "package_release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleasePackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        version_patch = patch.object(release, "version_from_repo", return_value="0.1.0")
        version_patch.start()
        self.addCleanup(version_patch.stop)
        self.source = self.root / "input"
        self.source.mkdir()
        self.commit = "a" * 40
        for platform in release.PLATFORMS:
            folder = self.source / f"sdk-{platform}"
            folder.mkdir()
            with zipfile.ZipFile(folder / f"cryptseal-0.1.0-{platform}.zip", "w") as zf:
                zf.writestr("sdk/library.bin", b"native " + platform.encode())
            wheel_name = {
                "windows-x86_64": "cryptseal-0.1.0-py3-none-win_amd64.whl",
                "macos-aarch64": "cryptseal-0.1.0-py3-none-macosx_12_0_arm64.whl",
                "linux-x86_64": "cryptseal-0.1.0-py3-none-manylinux_2_28_x86_64.whl",
            }[platform]
            self.archive(folder / wheel_name, "cryptseal/library.bin", b"wheel " + platform.encode())
            (folder / "metadata.json").write_text(json.dumps({"version": "0.1.0", "platform": platform, "commit": self.commit}))
            self.write_sums(folder)
        jvm = self.source / "jvm-distribution"
        jvm.mkdir()
        for module in ("cryptseal", "cryptseal-jna"):
            for kind in ("", "-sources", "-javadoc"):
                self.archive(jvm / f"{module}-0.1.0{kind}.jar", "sdk/Class.class", b"jar " + module.encode() + kind.encode())
        self.add_compact_sdk(jvm, b"jar cryptseal")
        for module in ('cryptseal', 'cryptseal-jna'):
            (jvm/f'{module}-0.1.0.ivy.xml').write_bytes(release.ivy_descriptor(module, '0.1.0'))
        (jvm / "metadata.json").write_text(json.dumps({"version": "0.1.0", "platform": "jvm", "commit": self.commit}))
        self.write_sums(jvm)
        self.output = self.root / "out"

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def archive(path, name, data):
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr(name, data)

    @staticmethod
    def add_compact_sdk(folder, compiled_class):
        version_file = 'META-INF/cryptseal/version.txt'
        with zipfile.ZipFile(folder / 'cryptseal-0.1.0.jar', 'a') as full:
            full.writestr(version_file, b'0.1.0\n')
        with zipfile.ZipFile(folder / 'cryptseal-0.1.0-compact.jar', 'w') as compact:
            compact.writestr('sdk/Class.class', compiled_class)
            compact.writestr(version_file, b'0.1.0\n')
            for platform, filename in release.JNI_LIBRARIES.items():
                compact.writestr(f'META-INF/cryptseal/{platform}/{filename}', b'JNI library')

    @staticmethod
    def write_sums(folder):
        entries = []
        for path in sorted(folder.iterdir()):
            if path.name == "SHA256SUMS":
                continue
            entries.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
        (folder / "SHA256SUMS").write_text("\n".join(entries) + "\n")

    def collect(self):
        args = type("Args", (), {"collect_dir": str(self.source), "output": str(self.output), "commit": self.commit})()
        release.collect(args)

    def test_collect_and_verify_complete_artifacts(self):
        self.collect()
        release.verify(type("Args", (), {"verify_dir": str(self.output), "commit": self.commit})())

    def test_rejects_tampered_checksum(self):
        target = self.source / "sdk-windows-x86_64" / "cryptseal-0.1.0-windows-x86_64.zip"
        target.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.collect()

    def test_rejects_missing_platform(self):
        import shutil
        shutil.rmtree(self.source / "sdk-macos-aarch64")
        with self.assertRaisesRegex(ValueError, "expected one sdk-macos-aarch64"):
            self.collect()

    def test_rejects_version_mismatch(self):
        metadata = self.source / "sdk-linux-x86_64" / "metadata.json"
        data = json.loads(metadata.read_text())
        data["version"] = "0.2.0"
        metadata.write_text(json.dumps(data))
        self.write_sums(metadata.parent)
        with self.assertRaisesRegex(ValueError, "metadata mismatch"):
            self.collect()

    def test_rejects_jvm_metadata_mismatch(self):
        folder = self.source / "jvm-distribution"
        (folder / "metadata.json").write_text(json.dumps({"version": "0.1.0", "platform": "jvm", "commit": "b" * 40}))
        self.write_sums(folder)
        with self.assertRaisesRegex(ValueError, "JVM metadata mismatch"):
            self.collect()

    def test_rejects_external_backend_runtime_in_compact_jar(self):
        folder = self.source / 'jvm-distribution'
        with zipfile.ZipFile(folder / 'cryptseal-0.1.0-compact.jar', 'a') as compact:
            compact.writestr('META-INF/cryptseal/windows-x86_64/fido2.dll', b'external backend')
        self.write_sums(folder)
        with self.assertRaisesRegex(ValueError, 'Unexpected compact JAR native resource'):
            self.collect()

    def test_rejects_unchecked_stale_file(self):
        (self.source / "sdk-windows-x86_64" / "old.zip").write_bytes(b"old")
        with self.assertRaisesRegex(ValueError, "unchecked or missing"):
            self.collect()

    def test_rejects_windows_drive_checksum_path(self):
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            release.safe_rel("C:\\outside.txt")

    def test_rejects_archive_path_traversal(self):
        folder = self.source / "sdk-linux-x86_64"
        archive = folder / "cryptseal-0.1.0-linux-x86_64.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("../escape", b"bad")
        self.write_sums(folder)
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            self.collect()

    def test_rejects_renamed_fixture_inside_wheel(self):
        wheel = self.source / 'sdk-windows-x86_64' / 'cryptseal-0.1.0-py3-none-win_amd64.whl'
        self.archive(wheel, 'cryptseal/cryptseal.dll', b'native ' + release.TEST_FIXTURE_MARKER)
        self.write_sums(wheel.parent)
        with self.assertRaisesRegex(ValueError, 'test fixture marker'):
            self.collect()

    def test_rejects_fixture_inside_nested_release_jar(self):
        jar = io.BytesIO()
        with zipfile.ZipFile(jar, 'w') as archive:
            archive.writestr('META-INF/cryptseal/windows-x86_64/cryptseal.dll',
                             release.TEST_FIXTURE_MARKER)
        bundle = io.BytesIO()
        with zipfile.ZipFile(bundle, 'w') as archive:
            archive.writestr('io/example/sdk.jar', jar.getvalue())
        with self.assertRaisesRegex(ValueError, 'test fixture marker'):
            release.check_release_content('release-bundle.zip', bundle.getvalue())

    def test_rejects_local_files_in_release(self):
        for name in ['config/key.ref', 'keys/disposable.simkey', '.env', 'native/debug.pdb', 'build/library.so',
                     'libcryptseal-fixture.so']:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'local or test artifact'):
                release.check_release_content(name, b'test')

    def test_rejects_duplicate_members_and_symlinks(self):
        for symlink in [False, True]:
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, 'w') as output:
                if symlink:
                    entry = zipfile.ZipInfo('lib/link.so')
                    entry.external_attr = 0o120777 << 16
                    output.writestr(entry, b'target')
                else:
                    import warnings
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore', UserWarning)
                        output.writestr('lib/sdk.so', b'first')
                        output.writestr('lib/sdk.so', b'second')
            with self.subTest(symlink=symlink), self.assertRaisesRegex(ValueError, 'symlink|duplicate'):
                release.check_release_content('sdk.zip', archive.getvalue())

    def test_native_package_is_deterministic(self):
        native = self.root / "native"
        wheels = self.root / "wheels"
        native.mkdir()
        wheels.mkdir()
        (native / "libcryptseal.so").write_bytes(b"library")
        (native / "include").mkdir()
        (native / "include" / "cryptseal.h").write_bytes(b"header")
        wheel = wheels / "cryptseal-0.1.0-py3-none-manylinux_2_28_x86_64.whl"
        self.archive(wheel, "cryptseal/library.bin", b"wheel")
        first, second = self.root / "first", self.root / "second"
        for output in (first, second):
            args = type("Args", (), {"platform": "linux-x86_64", "native_dir": str(native), "wheel_dir": str(wheels), "output": str(output), "commit": self.commit})()
            release.make_native(args)
        archive = "cryptseal-0.1.0-linux-x86_64.zip"
        self.assertEqual(hashlib.sha256((first / archive).read_bytes()).digest(), hashlib.sha256((second / archive).read_bytes()).digest())
        with zipfile.ZipFile(first / archive) as zf:
            self.assertEqual([x.filename for x in zf.infolist()], ["include/cryptseal.h", "libcryptseal.so"])
            self.assertTrue(all(x.date_time == (1980, 1, 1, 0, 0, 0) for x in zf.infolist()))

    def test_rejects_mismatched_wheel_version(self):
        native = self.root / "native"
        wheels = self.root / "wheels"
        native.mkdir()
        wheels.mkdir()
        (native / "library.bin").write_bytes(b"library")
        (wheels / "cryptseal-0.2.0-py3-none-win_amd64.whl").write_bytes(b"wheel")
        args = type("Args", (), {"platform": "windows-x86_64", "native_dir": str(native), "wheel_dir": str(wheels), "output": str(self.root / "out"), "commit": self.commit})()
        with self.assertRaisesRegex(ValueError, "wheel version/name mismatch"):
            release.make_native(args)

    def test_rejects_wrong_wheel_distribution(self):
        native = self.root / "native"
        wheels = self.root / "wheels"
        native.mkdir()
        wheels.mkdir()
        (native / "library.bin").write_bytes(b"library")
        (wheels / "other-0.1.0-py3-none-win_amd64.whl").write_bytes(b"wheel")
        args = type("Args", (), {"platform": "windows-x86_64", "native_dir": str(native), "wheel_dir": str(wheels), "output": str(self.root / "out"), "commit": self.commit})()
        with self.assertRaisesRegex(ValueError, "wheel distribution/name"):
            release.make_native(args)

    def test_package_jvm_writes_expected_metadata_and_checksums(self):
        source = self.root / "jvm-input"
        jna = self.root / "jna-input"
        output = self.root / "jvm-output"
        for folder in (source, jna):
            folder.mkdir()
        for module, folder in (("cryptseal", source), ("cryptseal-jna", jna)):
            for suffix in ("", "-sources", "-javadoc"):
                self.archive(folder / f"{module}-0.1.0{suffix}.jar", "sdk/Class.class", b"jar")
        self.add_compact_sdk(source, b"jar")
        args = type("Args", (), {"jar_dir": str(source), "jna_jar_dir": str(jna), "output": str(output), "commit": self.commit})()
        release.package_jvm(args)
        self.assertEqual(json.loads((output / "metadata.json").read_text()), {"version": "0.1.0", "platform": "jvm", "commit": self.commit})
        self.assertEqual(len(release.check_sums(output)), 10)

    def test_ivy_keeps_the_sdk_and_jna_dependencies_separate(self):
        import xml.etree.ElementTree as ET
        base = ET.fromstring(release.ivy_descriptor('cryptseal', '0.1.0'))
        self.assertEqual(base.findall('./dependencies/dependency'), [])
        jna = ET.fromstring(release.ivy_descriptor('cryptseal-jna', '0.1.0'))
        dependencies = {(d.get('org'), d.get('name'), d.get('rev'))
                        for d in jna.findall('./dependencies/dependency')}
        self.assertEqual(dependencies, {
            (release.JVM_GROUP, 'cryptseal', '0.1.0'),
            ('net.java.dev.jna', 'jna', release.jna_version())})
        default = [a for a in jna.findall('./publications/artifact') if a.get('conf') == 'default']
        self.assertEqual(len(default), 1)

    def test_release_rejects_merging_jna_into_the_sdk(self):
        folder = self.source/'jvm-distribution'
        self.archive(folder/'cryptseal-0.1.0.jar',
                     'io/github/steveoberst/cryptseal/jna/internal/JnaBindings.class', b'merged')
        self.write_sums(folder)
        with self.assertRaisesRegex(ValueError, 'Base JVM SDK must not contain'):
            self.collect()


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Build deterministic Cryptseal release assets and audit CI artifacts."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import sys
import zipfile
import xml.etree.ElementTree as ET

if __package__:
    from .release_version import python_version, read_version
else:
    from release_version import python_version, read_version

JNI_LIBRARIES = {"windows-x86_64": "cryptseal.dll", "macos-aarch64": "libcryptseal.dylib",
                 "linux-x86_64": "libcryptseal.so"}
PLATFORMS = tuple(JNI_LIBRARIES)
TEST_FIXTURE_MARKER = b"CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE"
JVM_GROUP = 'io.github.steveoberst'


def jna_version() -> str:
    lock = (Path(__file__).resolve().parents[1] / 'jvm/jna/gradle.lockfile').read_text(encoding='utf-8')
    matches = re.findall(r'^net\.java\.dev\.jna:jna:([^=\s]+)=', lock, re.M)
    if len(matches) != 1:
        fail('Expected one locked JNA runtime version')
    return matches[0]


def ivy_descriptor(module: str, version: str) -> bytes:
    root = ET.Element('ivy-module', {'version': '2.0', 'xmlns:m': 'http://ant.apache.org/ivy/maven'})
    ET.SubElement(root, 'info', {'organisation': JVM_GROUP, 'module': module, 'revision': version})
    configurations = ET.SubElement(root, 'configurations')
    classifiers = ('sources', 'javadoc', 'compact') if module == 'cryptseal' else ('sources', 'javadoc')
    for configuration in ('default', *classifiers):
        ET.SubElement(configurations, 'conf', {'name': configuration, 'visibility': 'public'})
    publications = ET.SubElement(root, 'publications')
    for classifier in ('', *classifiers):
        attributes = {'name': module, 'type': 'jar', 'ext': 'jar', 'conf': classifier or 'default'}
        if classifier: attributes['m:classifier'] = classifier
        ET.SubElement(publications, 'artifact', attributes)
    dependencies = ET.SubElement(root, 'dependencies')
    if module == 'cryptseal-jna':
        for org, name, revision in ((JVM_GROUP, 'cryptseal', version), ('net.java.dev.jna', 'jna', jna_version())):
            ET.SubElement(dependencies, 'dependency', {'org': org, 'name': name, 'rev': revision,
                                                      'conf': 'default->default'})
    ET.indent(root)
    return ET.tostring(root, encoding='utf-8', xml_declaration=True)+b'\n'


def jvm_asset_names(version: str) -> set[str]:
    return {f'{module}-{version}{suffix}.jar' for module in ('cryptseal','cryptseal-jna')
            for suffix in ('','-sources','-javadoc')} | {
                f'{module}-{version}.ivy.xml' for module in ('cryptseal','cryptseal-jna')} | {
                f'cryptseal-{version}-compact.jar'}


def check_jvm_modules(directory: Path, version: str) -> None:
    prefix = 'io/github/steveoberst/cryptseal/'
    for module in ('cryptseal', 'cryptseal-jna'):
        descriptor = directory/f'{module}-{version}.ivy.xml'
        if descriptor.read_bytes() != ivy_descriptor(module, version):
            fail('JVM dependency descriptor differs from the repository contract: '+descriptor.name)
        with zipfile.ZipFile(directory/f'{module}-{version}.jar') as jar:
            names = jar.namelist()
            if any(n.startswith('com/sun/jna/') for n in names):
                fail('JNA runtime must remain a separate dependency')
            if module == 'cryptseal' and any(n.startswith(prefix+'jna/') for n in names):
                fail('Base JVM SDK must not contain the JNA module')
            if module == 'cryptseal-jna' and any(n.startswith(prefix) and not n.startswith(prefix+'jna/')
                                               and n.endswith('.class') for n in names):
                fail('JNA module must not duplicate the public JVM SDK')
    check_compact_sdk(directory, version)


def check_compact_sdk(directory: Path, version: str) -> None:
    with zipfile.ZipFile(directory / f'cryptseal-{version}.jar') as full, \
            zipfile.ZipFile(directory / f'cryptseal-{version}-compact.jar') as compact:
        def sdk_files(jar):
            return {entry.filename: jar.read(entry) for entry in jar.infolist()
                    if not entry.is_dir() and not entry.filename.startswith('META-INF/cryptseal/')}

        if sdk_files(full) != sdk_files(compact):
            fail('Compact JAR differs from the full SDK outside native resources')
        required = {f'META-INF/cryptseal/{platform}/{file}' for platform, file in JNI_LIBRARIES.items()}
        resources = {entry.filename for entry in compact.infolist()
                     if not entry.is_dir() and entry.filename.startswith('META-INF/cryptseal/')}
        if not required <= resources:
            fail('Compact JAR is missing a platform JNI library')
        for path in resources - required - {'META-INF/cryptseal/version.txt'}:
            platform, _, file = path.removeprefix('META-INF/cryptseal/').partition('/')
            if platform in JNI_LIBRARIES and (file == 'dependencies.txt' or
                    platform == 'linux-x86_64' and re.fullmatch(r'libcrypto\.so\.\d+', file)):
                continue
            fail(f'Unexpected compact JAR native resource: {path}')
        version_file = 'META-INF/cryptseal/version.txt'
        if version_file not in resources or version_file not in full.namelist() or (
                compact.read(version_file) != full.read(version_file)):
            fail('Compact JAR has a different SDK version resource')


def fail(message: str) -> "NoReturn":
    raise ValueError(message)


def version_from_repo() -> str:
    return read_version()


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check_release_content(name: str, data: bytes, depth: int = 0) -> None:
    """Reject local credentials and test compositions, including nested JARs."""
    path = PurePosixPath(safe_rel(name))
    if ({'build', 'test-fixture', '__pycache__', '.idea', '.git', '.venv', 'node_modules'}
            .intersection(path.parts) or 'fixture' in path.name.lower()
            or path.suffix.lower() in {'.pdb', '.dmp', '.ref', '.cse', '.key', '.simkey', '.pem', '.pfx', '.p12'}
            or path.name == '.env' or path.name.startswith('.env.')):
        fail(f"local or test artifact in release: {name}")
    if TEST_FIXTURE_MARKER in data:
        fail(f"test fixture marker in release: {name}")
    if path.suffix.lower() in {'.zip', '.jar', '.whl'}:
        if depth >= 4:
            fail(f"release archive nesting exceeds its limit: {name}")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            seen = set()
            for entry in archive.infolist():
                entry_name = safe_rel(entry.filename.rstrip('/'))
                if entry_name in seen:
                    fail(f"duplicate release archive member: {entry_name}")
                seen.add(entry_name)
                if stat.S_ISLNK(entry.external_attr >> 16):
                    fail(f"symlink in release archive: {entry_name}")
                if not entry.is_dir():
                    check_release_content(entry_name, archive.read(entry), depth + 1)


def check_wheel(path: Path, version: str) -> None:
    # This project publishes py3/none wheels containing a platform native library.
    parts = path.name[:-4].split("-")
    if len(parts) != 5 or parts[0].lower().replace("_", "-") != "cryptseal":
        fail(f"unexpected wheel distribution/name: {path.name}")
    expected = python_version(version)
    if parts[1] != expected or parts[2] != "py3" or parts[3] != "none":
        fail(f"wheel version/name mismatch: {path.name} (expected {expected})")
    check_release_content(path.name, path.read_bytes())


def wheel_matches_platform(path: Path, platform: str) -> bool:
    wheel_platform = path.name[:-4].split("-")[-1].lower()
    if platform == "windows-x86_64":
        return wheel_platform == "win_amd64"
    if platform == "macos-aarch64":
        return wheel_platform.startswith("macosx_") and (wheel_platform.endswith("_arm64") or wheel_platform.endswith("_aarch64"))
    return (wheel_platform == "linux_x86_64"
            or wheel_platform.startswith("manylinux") and wheel_platform.endswith("_x86_64")
            or wheel_platform.startswith("musllinux") and wheel_platform.endswith("_x86_64"))


def write_sums(root: Path, files: list[Path]) -> None:
    lines = [f"{sha256(p)}  {p.name}" for p in sorted(files, key=lambda x: x.name)]
    (root / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")


def make_native(args: argparse.Namespace) -> None:
    if args.platform not in PLATFORMS:
        fail(f"unsupported platform: {args.platform}")
    version = version_from_repo()
    native, wheels, output = map(Path, (args.native_dir, args.wheel_dir, args.output))
    if not native.is_dir() or not wheels.is_dir():
        fail("native and wheel directories must exist")
    wheel_files = sorted(wheels.glob("*.whl"))
    if len(wheel_files) != 1:
        fail(f"expected exactly one wheel in {wheels}")
    check_wheel(wheel_files[0], version)
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"cryptseal-{version}-{args.platform}.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        entries = []
        for source in native.rglob("*"):
            if source.is_symlink():
                fail(f"symlink in native install tree: {source}")
            if source.is_file():
                rel = source.relative_to(native).as_posix()
                if not rel or ".." in PurePosixPath(rel).parts:
                    fail(f"unsafe archive path: {rel}")
                entries.append((rel, source))
        for rel, source in sorted(entries):
            data = source.read_bytes()
            check_release_content(rel, data)
            info = zipfile.ZipInfo(rel, (1980, 1, 1, 0, 0, 0))
            mode = stat.S_IMODE(source.stat().st_mode)
            info.external_attr = (stat.S_IFREG | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    wheel_copy = output / wheel_files[0].name
    wheel_copy.write_bytes(wheel_files[0].read_bytes())
    metadata = output / "metadata.json"
    metadata.write_text(json.dumps({"version": version, "platform": args.platform, "commit": args.commit}, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    write_sums(output, [archive, wheel_copy, metadata])


def safe_rel(name: str) -> str:
    p = PurePosixPath(name.replace("\\", "/"))
    if (p.is_absolute() or PureWindowsPath(name).drive or ":" in name or not p.parts
            or any(part in ("", ".", "..") for part in p.parts)):
        fail(f"unsafe path in checksum/archive: {name}")
    return p.as_posix()


def check_sums(directory: Path) -> list[Path]:
    sums = directory / "SHA256SUMS"
    if not sums.is_file():
        fail(f"missing checksum file in {directory}")
    verified = []
    seen = set()
    for path in directory.rglob("*"):
        if path.is_symlink():
            fail(f"symlink in artifact directory: {path}")
    for line in sums.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-fA-F]{64})  (.+)", line)
        if not match:
            fail(f"malformed checksum entry in {sums}: {line}")
        name = safe_rel(match.group(2))
        if name in seen:
            fail(f"duplicate checksum entry: {name}")
        seen.add(name)
        path = directory.joinpath(*PurePosixPath(name).parts)
        if not path.is_file() or not path.resolve().is_relative_to(directory.resolve()):
            fail(f"checksum path missing or escapes artifact: {name}")
        if sha256(path).lower() != match.group(1).lower():
            fail(f"checksum mismatch: {name}")
        check_release_content(path.name, path.read_bytes())
        verified.append(path)
    actual = {
        p.relative_to(directory).as_posix()
        for p in directory.rglob("*")
        if p.is_file() and p.relative_to(directory).as_posix() != "SHA256SUMS"
    }
    if actual != seen:
        fail(f"artifact has unchecked or missing files in {directory}")
    return verified


def collect(args: argparse.Namespace) -> None:
    source, output = Path(args.collect_dir), Path(args.output)
    version = version_from_repo()
    if not source.is_dir():
        fail(f"collection directory does not exist: {source}")
    staged: dict[str, Path] = {}
    for platform in PLATFORMS:
        candidates = [p for p in source.rglob("metadata.json") if p.parent.name == f"sdk-{platform}"]
        if len(candidates) != 1:
            fail(f"expected one sdk-{platform} metadata.json, found {len(candidates)}")
        folder = candidates[0].parent
        metadata = json.loads(candidates[0].read_text(encoding="utf-8"))
        if metadata != {"version": version, "platform": platform, "commit": args.commit}:
            fail(f"metadata mismatch for {platform}: {metadata}")
        files = check_sums(folder)
        zips = [p for p in files if p.name == f"cryptseal-{version}-{platform}.zip"]
        wheels = [p for p in files if p.suffix == ".whl"]
        if len(zips) != 1 or len(wheels) != 1:
            fail(f"incomplete platform artifact for {platform}")
        check_wheel(wheels[0], version)
        if not wheel_matches_platform(wheels[0], platform):
            fail(f"wheel does not target {platform}: {wheels[0].name}")
        if {p.name for p in files} != {zips[0].name, wheels[0].name, "metadata.json"}:
            fail(f"unexpected SDK files for {platform}")
        for path in files:
            if path.name in ("metadata.json", "SHA256SUMS"):
                continue
            if path.name in staged and sha256(staged[path.name]) != sha256(path):
                fail(f"conflicting duplicate asset name: {path.name}")
            staged[path.name] = path
    jvm_dirs = [p.parent for p in source.rglob("SHA256SUMS") if p.parent.name == "jvm-distribution"]
    if len(jvm_dirs) != 1:
        fail(f"expected one jvm-distribution checksum set, found {len(jvm_dirs)}")
    jvm_files = check_sums(jvm_dirs[0])
    expected_jvm = jvm_asset_names(version)
    if not expected_jvm.issubset({p.name for p in jvm_files}):
        fail("JVM artifact must include separate main/JNA JARs, sources, Javadocs, and Ivy descriptors")
    jvm_metadata = json.loads((jvm_dirs[0] / "metadata.json").read_text(encoding="utf-8"))
    if jvm_metadata != {"version": version, "platform": "jvm", "commit": args.commit}:
        fail(f"JVM metadata mismatch: {jvm_metadata}")
    if {p.name for p in jvm_files} != expected_jvm | {"metadata.json"}:
        fail("JVM artifact contains unexpected files")
    check_jvm_modules(jvm_dirs[0], version)
    for path in jvm_files:
        if path.name in ("metadata.json", "SHA256SUMS"):
            continue
        if path.name in staged and sha256(staged[path.name]) != sha256(path):
            fail(f"conflicting duplicate asset name: {path.name}")
        staged[path.name] = path
    output.mkdir(parents=True, exist_ok=True)
    for name, source_path in sorted(staged.items()):
        (output / name).write_bytes(source_path.read_bytes())
    metadata_out = output / "metadata.json"
    metadata_out.write_text(json.dumps({"version": version, "commit": args.commit, "platforms": list(PLATFORMS)}, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    write_sums(output, [output / n for n in staged] + [metadata_out])


def verify(args: argparse.Namespace) -> None:
    root = Path(args.verify_dir)
    metadata = json.loads((root / "metadata.json").read_text(encoding="utf-8"))
    version = version_from_repo()
    if (metadata.get("version") != version or metadata.get("commit") != args.commit
            or metadata.get("platforms") != list(PLATFORMS)):
        fail(f"aggregate metadata mismatch: {metadata}")
    files = check_sums(root)
    names = {p.name for p in files}
    wheel_count = sum(1 for p in files if p.suffix == ".whl")
    for platform in PLATFORMS:
        if f"cryptseal-{version}-{platform}.zip" not in names:
            fail(f"aggregate is missing platform assets for {platform}")
    if wheel_count < len(PLATFORMS):
        fail("aggregate is missing platform wheels")
    if not jvm_asset_names(version).issubset(names):
        fail("aggregate is missing JVM assets")
    check_jvm_modules(root, version)


def package_jvm(args: argparse.Namespace) -> None:
    version = version_from_repo()
    output = Path(args.output)
    inputs = {
        f"{module}-{version}{suffix}.jar": Path(directory) / f"{module}-{version}{suffix}.jar"
        for module, directory in (("cryptseal", args.jar_dir), ("cryptseal-jna", args.jna_jar_dir))
        for suffix in ("", "-sources", "-javadoc")
    }
    compact = f"cryptseal-{version}-compact.jar"
    inputs[compact] = Path(args.jar_dir) / compact
    if any(not path.is_file() for path in inputs.values()):
        fail("JVM packaging input is missing a required SDK or JNA JAR")
    output.mkdir(parents=True, exist_ok=True)
    for name, path in inputs.items():
        check_release_content(name, path.read_bytes())
        (output / name).write_bytes(path.read_bytes())
    for module in ('cryptseal', 'cryptseal-jna'):
        (output/f'{module}-{version}.ivy.xml').write_bytes(ivy_descriptor(module, version))
    check_jvm_modules(output, version)
    sdk = output / f"cryptseal-{version}.jar"
    print(f"JVM SDK JAR: {sdk.stat().st_size:,} bytes")
    print(f"Compact JVM SDK JAR: {(output / compact).stat().st_size:,} bytes")
    with zipfile.ZipFile(sdk) as archive:
        for platform in sorted(PLATFORMS):
            prefix = f"META-INF/cryptseal/{platform}/"
            size = sum(entry.compress_size for entry in archive.infolist()
                       if entry.filename.startswith(prefix))
            print(f"{platform} compressed native resources: {size:,} bytes")
    metadata = output / "metadata.json"
    metadata.write_text(json.dumps({"version": version, "platform": "jvm", "commit": args.commit}, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    write_sums(output, [output / name for name in sorted(jvm_asset_names(version))] + [metadata])


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("package")
    p.add_argument("--platform", required=True)
    p.add_argument("--native-dir", required=True)
    p.add_argument("--wheel-dir", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--commit", required=True)
    p.set_defaults(func=make_native)
    p = sub.add_parser("package-jvm")
    p.add_argument("--jar-dir", required=True)
    p.add_argument("--jna-jar-dir", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--commit", required=True)
    p.set_defaults(func=package_jvm)
    p = sub.add_parser("collect")
    p.add_argument("--collect-dir", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--commit", required=True)
    p.set_defaults(func=collect)
    p = sub.add_parser("verify")
    p.add_argument("--verify-dir", required=True)
    p.add_argument("--commit", required=True)
    p.set_defaults(func=verify)
    argv = sys.argv[1:]
    # The per-platform CI invocation is intentionally short and needs no verb.
    if argv and argv[0].startswith("--") and "--platform" in argv:
        argv.insert(0, "package")
    args = parser.parse_args(argv)
    try:
        args.func(args)
        return 0
    except (OSError, ValueError, json.JSONDecodeError, zipfile.BadZipFile) as exc:
        print(f"release packaging error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

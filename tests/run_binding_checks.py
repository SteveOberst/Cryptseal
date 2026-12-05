"""Exercise the JVM and Python SDKs against staged production and test builds."""

import argparse
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def run(*args, env=None):
    subprocess.run(args, cwd=ROOT, env=env, check=True)


def check_windows_extraction(java, java_options, classpath, work):
    with tempfile.TemporaryDirectory(prefix="native-cleanup-", dir=work) as temporary:
        root = Path(temporary).resolve()
        platform = root / "cryptseal/old/windows-x86_64"
        stale = platform / "instance-stale"
        stale.mkdir(parents=True)
        (stale / ".cryptseal-lease").write_bytes(b"\x01")
        (stale / "old.dll").touch()
        legacy = platform / "instance-legacy"
        legacy.mkdir()
        (legacy / "cryptseal.dll").touch()
        work_file = root / "ready"
        command = [java, *java_options, f"-Dcryptseal.native.dir={root}",
                   "-cp", classpath, "tests/jvm/NativeExtraction.java"]
        with subprocess.Popen([*command, str(work_file)], cwd=ROOT, stdin=subprocess.PIPE) as active:
            try:
                deadline = time.monotonic() + 30
                while not work_file.exists():
                    if active.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("The first JVM did not load Cryptseal")
                    time.sleep(0.05)
                assert not stale.exists() and (legacy / "cryptseal.dll").exists()
                live, = root.glob("cryptseal/*/windows-x86_64/instance-*/.cryptseal-lease")
                run(*command)
                assert live.is_file() and (live.parent / "cryptseal.dll").is_file()
                assert len(list(root.glob("cryptseal/*/windows-x86_64/instance-*/.cryptseal-lease"))) == 2
            finally:
                if active.poll() is None:
                    active.kill()
                active.wait(timeout=15)
        run(*command)
        assert not live.exists() and (legacy / "cryptseal.dll").exists()
        assert len(list(root.glob("cryptseal/*/windows-x86_64/instance-*/.cryptseal-lease"))) == 1
    print("Windows native cleanup passed across parallel and terminated JVMs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", required=True, type=Path)
    parser.add_argument("--python-package", required=True, type=Path)
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--jna-classpath", help="JNA adapter and JNA runtime jars, separated by the host path separator")
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()
    java = shutil.which("java")
    javac = shutil.which("javac")
    if not java or not javac:
        raise SystemExit("Java 21 JDK is required")

    jar = args.jar.resolve()
    java_options = ["-Xcheck:jni"]
    classpath = str(jar)
    if args.jna_classpath:
        java_options.append("-Dcryptseal.binding=jna")
        classpath = os.pathsep.join((classpath, args.jna_classpath))
        # A wheel contains a C ABI build with JNI disabled. Use its libraries
        # ahead of the JAR resources to exercise an independent JNA-only load.
        target_os, library_name = {
            "win32": ("windows", "cryptseal.dll"),
            "darwin": ("macos", "libcryptseal.dylib"),
            "linux": ("linux", "libcryptseal.so"),
        }[sys.platform]
        arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
        resources = args.work.resolve() / "c-abi-resources"
        native = resources / "META-INF" / "cryptseal" / f"{target_os}-{arch}"
        native.mkdir(parents=True, exist_ok=True)
        for source in (args.python_package / "cryptseal").iterdir():
            if source.is_file() and (source.name == "dependencies.txt" or source.suffix in (".dll", ".dylib", ".so") or ".so." in source.name):
                shutil.copyfile(source, native / source.name)
        if not (native / library_name).is_file():
            raise SystemExit("The installed wheel is missing its C ABI library")
        classpath = os.pathsep.join((str(resources), classpath))
    env = dict(os.environ, PYTHONPATH=str(args.python_package.resolve()), PYTHONDONTWRITEBYTECODE="1",
               CRYPTSEAL_TEST_FIXTURE="0")
    run(java, *java_options, "-cp", classpath, "tests/jvm/Smoke.java")
    args.work.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        check_windows_extraction(java, java_options, classpath, args.work.resolve())
    stripped = args.work.resolve() / "cryptseal-no-natives.jar"
    with zipfile.ZipFile(jar) as source, zipfile.ZipFile(stripped, "w") as target:
        for entry in source.infolist():
            if not entry.filename.startswith("META-INF/cryptseal/"):
                target.writestr(entry, source.read(entry.filename))
    classes = args.work.resolve() / "load-status-classes"
    classes.mkdir(parents=True, exist_ok=True)
    run(javac, "-cp", str(stripped), "-d", str(classes), "tests/jvm/LoadStatus.java")
    test_classpath = os.pathsep.join((str(classes), str(stripped)))
    run(java, "-cp", test_classpath, "LoadStatusCheck", "missing")
    run(java, "-Dcryptseal.binding=invalid", "-cp", test_classpath,
        "LoadStatusCheck", "invalid-binding")
    run(java, "-Dcryptseal.native.platform=../../invalid", "-cp", test_classpath,
        "LoadStatusCheck", "invalid-platform")
    run(java, "-Dcryptseal.native.platform=unsupported-target", "-cp", test_classpath,
        "LoadStatusCheck", "unsupported")
    if args.jna_classpath:
        run(java, "-Dcryptseal.test.binding=jna", "-cp", classpath, "tests/jvm/Smoke.java")
        # Force JNI with both modules present, using the JNI-enabled JAR.
        run(java, "-Xcheck:jni", "-Dcryptseal.binding=jni", "-cp",
            os.pathsep.join((str(jar), args.jna_classpath)), "tests/jvm/Smoke.java")
    run(sys.executable, "-m", "unittest", "discover", "-s", "tests/python", "-v", env=env)

    if args.fixture:
        classes = args.fixture.resolve()
        libraries = list((classes / "META-INF" / "cryptseal").glob("*/*"))
        if len(libraries) != 1:
            raise SystemExit("Expected one separately staged test library")
        target = args.work.resolve() / "cryptseal"
        shutil.copytree(args.python_package / "cryptseal", target, dirs_exist_ok=True)
        shutil.copyfile(libraries[0], target / libraries[0].name)
        fixture_classpath = os.pathsep.join((str(classes), classpath))
        env.update(PYTHONPATH=str(target.parent), CRYPTSEAL_TEST_FIXTURE="1")
        run(java, *java_options, "-cp", fixture_classpath, "tests/jvm/Smoke.java", "fixture")
        run(sys.executable, "-m", "unittest", "discover", "-s", "tests/python", "-v", env=env)


if __name__ == "__main__":
    main()

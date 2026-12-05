"""Run strict silent-storage acceptance in separate Java 21 processes."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/jvm/HardwareAcceptance.java"


def run(command, env):
    return subprocess.run(command, cwd=ROOT, env=env, check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", required=True, type=Path,
                        help="JNI-enabled Cryptseal JVM JAR")
    parser.add_argument("--directory", required=True, type=Path,
                        help="new directory for durable references and synthetic test records")
    parser.add_argument("--cleanup-windows", action="store_true",
                        help="attempt verified credential deletion after the open process on Windows")
    parser.add_argument("--java", default=shutil.which("java"), help="Java 21 launcher")
    args = parser.parse_args()
    if not args.java:
        parser.error("Java 21 is required")
    jar = args.jar.resolve()
    if not jar.is_file():
        parser.error(f"JVM JAR does not exist: {jar}")
    directory = args.directory.resolve()
    if directory.exists():
        parser.error(f"acceptance directory already exists; choose a new path: {directory}")

    env = dict(os.environ)
    env["CRYPTSEAL_TEST_FIXTURE"] = "0"
    command = [args.java, "-Dcryptseal.binding=jni", "-cp", str(jar), str(SOURCE)]
    probe = run([*command, "probe"], env)
    if probe.returncode == 3:
        print("Acceptance skipped: strict policy preflight is unavailable.")
        return 3
    if probe.returncode:
        return probe.returncode

    directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    if os.name != "nt":
        directory.chmod(0o700)
    create = run([*command, "create", str(directory)], env)
    if create.returncode:
        return create.returncode
    opened = run([*command, "open", str(directory)], env)
    if opened.returncode:
        return opened.returncode
    if args.cleanup_windows:
        if os.name == "nt":
            cleanup = run([*command, "cleanup", str(directory)], env)
            if cleanup.returncode:
                return cleanup.returncode
        else:
            print("Windows cleanup was requested on a non-Windows host; no deletion was attempted.")
    print(f"Acceptance files retained at {directory}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

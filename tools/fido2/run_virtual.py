#!/usr/bin/env python3
"""Build and exercise native Cryptseal against an isolated software CTAP process."""

from __future__ import annotations

import argparse
from pathlib import Path
import platform
import subprocess
import tempfile
import time


RUST_TOOLCHAIN = "1.100.1"


def command(args: list[str], cwd: Path, log: Path) -> None:
    with log.open("a", encoding="utf-8") as output:
        result = subprocess.run(args, cwd=cwd, stdout=output, stderr=subprocess.STDOUT,
                                timeout=600, check=False)
    if result.returncode:
        raise RuntimeError(f"Command failed ({result.returncode}): {args[0]}. See {log}")


def phase(authenticator: Path, client: Path, state: Path, records: Path,
          name: str, log: Path) -> None:
    # Linux's AF_UNIX pathname limit is small. A private /tmp directory also
    # avoids depending on socket support in the workspace's mounted filesystem.
    with tempfile.TemporaryDirectory(prefix="cryptseal-ctap-") as temporary:
        socket = Path(temporary) / "ctap.sock"
        with log.open("a", encoding="utf-8") as output:
            server = subprocess.Popen([str(authenticator), str(socket), str(state)],
                                      stdout=output, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 10
                while not socket.exists():
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f"Test authenticator did not start. See {log}")
                    time.sleep(0.05)
                command([str(client), str(socket), str(records), name], records, log)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo", default="cargo", help="Cargo/rustup executable; uses pinned Rust toolchain")
    parser.add_argument("--build-dir", type=Path, default=Path("build/fido2-virtual"))
    parser.add_argument("--skip-build", action="store_true", help="Run already-built test executables")
    args = parser.parse_args()
    if platform.system() != "Linux":
        parser.error("Run this harness on Linux (Ubuntu WSL is supported)")
    root = Path(__file__).resolve().parents[2]
    build = (root / args.build_dir).resolve()
    # The ignored build tree is the only supported persistent artifact location.
    if not build.is_relative_to(root / "build"):
        parser.error("--build-dir must be inside this repository's build directory")
    build.mkdir(parents=True, exist_ok=True)
    log = build / "integration.log"
    log.write_text("Virtual CTAP integration; software only, no hardware claim.\n", encoding="utf-8")
    if not args.skip_build:
        command([args.cargo, f"+{RUST_TOOLCHAIN}", "build", "--locked", "--release",
                 "--manifest-path", str(root / "tests/fido2/authenticator/Cargo.toml"),
                 "--target-dir", str(build / "authenticator")], root, log)
        command(["cmake", "-S", str(root / "tests/fido2"), "-B", str(build / "native"),
                 "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Debug"], root, log)
        command(["cmake", "--build", str(build / "native"), "--target", "cryptseal-fido2-integration"], root, log)
    run = Path(tempfile.mkdtemp(prefix="run-", dir=build))
    # Software credential state is disposable test material and never goes into
    # the user's real authenticator or home directory.
    records = run / "records"
    records.mkdir(mode=0o700)
    authenticator = build / "authenticator/release/cryptseal-virtual-ctap-test"
    client = build / "native/cryptseal-fido2-integration"
    for name in ("initial", "reopen", "other-device"):
        state = run / ("other-state" if name == "other-device" else "state")
        phase(authenticator, client, state, records, name, log)
        print(f"PASS {name}", flush=True)
    passes = sum(line.startswith("PASS ") for line in log.read_text(encoding="utf-8").splitlines())
    print(f"{passes} checks passed. Log: {log}")
    print(f"Disposable software credential state and records: {run}")


if __name__ == "__main__":
    main()

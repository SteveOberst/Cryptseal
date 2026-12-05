import argparse
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def run_tpm(swtpm, state, command):
    state.mkdir()
    process = subprocess.Popen([
        swtpm, "socket", "--tpm2", "--tpmstate", f"dir={state}",
        "--server", "type=tcp,port=2321,bindaddr=127.0.0.1",
        "--ctrl", "type=tcp,port=2322,bindaddr=127.0.0.1",
        "--flags", "startup-clear",
    ])
    try:
        deadline = time.monotonic() + 10
        while True:
            if process.poll() is not None:
                raise RuntimeError("swtpm exited before opening its control socket")
            try:
                with socket.create_connection(("127.0.0.1", 2322), timeout=0.2):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("swtpm did not open its control socket")
                time.sleep(0.05)
        subprocess.run(command, check=True, timeout=90)
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--swtpm", required=True)
    parser.add_argument("--program", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="cryptseal-swtpm-") as temporary:
        root = Path(temporary)
        reference = root / "storage.ref"
        run_tpm(args.swtpm, root / "original", (args.program, "first", reference))
        run_tpm(args.swtpm, root / "different", (args.program, "foreign", reference))


if __name__ == "__main__":
    raise SystemExit(main())

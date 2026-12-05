import argparse
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--swtpm", required=True)
    parser.add_argument("--ioctl", required=True)
    parser.add_argument("--program", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="cryptseal-swtpm-") as temporary:
        state = Path(temporary) / "state"
        state.mkdir()
        process = subprocess.Popen([
            args.swtpm, "socket", "--tpm2", "--tpmstate", f"dir={state}",
            "--server", "type=tcp,port=2321", "--ctrl", "type=tcp,port=2322",
            "--flags", "not-need-init",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
            startup = subprocess.run([args.ioctl, "--tcp", "127.0.0.1:2322", "--startup"],
                                     capture_output=True, text=True, timeout=10)
            if startup.returncode:
                raise RuntimeError(f"swtpm startup failed: {startup.stderr.strip()}")
            result = subprocess.run([args.program], check=False, timeout=90)
            return result.returncode
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    raise SystemExit(main())

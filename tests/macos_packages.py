"""Audit staged macOS SDK libraries without requiring a hardware authenticator."""

from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def run(*arguments: str) -> str:
    try:
        return subprocess.check_output(arguments, text=True, stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f'{" ".join(arguments)} failed:\n{error.output}') from error


def required_exports() -> set[str]:
    # The umbrella contains includes only. Read the same explicit C-header
    # manifest used by native export lists and binding generation.
    header = '\n'.join((ROOT / 'include/cryptseal' / name).read_text(encoding='utf-8')
                       for name in (ROOT / 'cmake/public-headers.txt').read_text().splitlines())
    result = {'_' + name for name in re.findall(r'CS_API\s+[^;]*?\b(cs_\w+)\s*\(', header)}
    if not result:
        raise RuntimeError('No public C exports found in the header manifest')
    return result


def audit(directory: Path) -> None:
    library = directory / "libcryptseal.dylib"
    if not library.is_file():
        raise RuntimeError(f"missing packaged library: {library}")
    if b'CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE' in library.read_bytes():
        raise RuntimeError(f"test fixture or simulation in production package: {library}")
    exports = set(run("nm", "-gUj", str(library)).splitlines())
    required = required_exports()
    missing = required - exports
    unexpected = {name for name in exports if name not in required and not name.startswith("_Java_io_github_steveoberst_cryptseal_Native_")}
    if missing or unexpected:
        raise RuntimeError(f"{library}: missing exports={sorted(missing)}, unexpected exports={sorted(unexpected)}")
    for binary in sorted(directory.glob("*.dylib")):
        run("lipo", str(binary), "-verify_arch", "arm64")
        run("codesign", "--verify", "--strict", str(binary))
        for line in run("otool", "-L", str(binary)).splitlines()[1:]:
            dependency = line.strip().split(" (", 1)[0]
            if dependency.startswith(("/System/Library/", "/usr/lib/")):
                continue
            name = Path(dependency).name
            if dependency.startswith(("@loader_path/", "@rpath/")) and (
                (directory / name).is_file() or name.startswith("libswift")
            ):
                continue
            raise RuntimeError(f"{binary}: dependency is outside the package/system: {dependency}")
    print(f"macOS package audit passed: {directory}")


if __name__ == "__main__":
    if sys.platform != "darwin":
        raise SystemExit("Run this audit on macOS")
    for argument in sys.argv[1:]:
        audit(Path(argument))

#!/usr/bin/env python3
"""Reject packaged Linux ELF objects that require a newer glibc baseline."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys


GLIBC_VERSION = re.compile(r"\bGLIBC_(\d+)\.(\d+)(?:\.(\d+))?\b")
ELF_MAGIC = b"\x7fELF"


def is_elf(path: Path) -> bool:
    with path.open("rb") as stream:
        return stream.read(4) == ELF_MAGIC


def version_tuple(match: re.Match[str]) -> tuple[int, int, int]:
    return tuple(int(part or 0) for part in match.groups())  # type: ignore[return-value]


def audit(path: Path, readelf: str, maximum: tuple[int, int, int]) -> list[str]:
    try:
        if not is_elf(path):
            return []
        result = subprocess.run(
            [readelf, "--version-info", "--wide", str(path)],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise RuntimeError(f"cannot inspect {path}: {error}") from error

    # Version definitions in a library describe what it can provide, not what
    # it needs. Only inspect the Verneed sections used by the dynamic loader.
    needs = re.findall(
        r"Version needs section.*?(?=\nVersion (?:symbols|definition|needs) section|\Z)",
        result.stdout,
        re.S,
    )
    versions = {version_tuple(match) for section in needs for match in GLIBC_VERSION.finditer(section)}
    if not versions:
        return []
    required = max(versions)
    if required > maximum:
        return [f"{path}: requires GLIBC_{required[0]}.{required[1]}.{required[2]}, "
                f"baseline is GLIBC_{maximum[0]}.{maximum[1]}.{maximum[2]}"]
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-glibc", default="2.28", help="maximum permitted glibc version (default: 2.28)")
    parser.add_argument("--readelf", default="readelf", help="readelf executable")
    parser.add_argument("--ldd", default="ldd", help="ldd executable")
    parser.add_argument("--include-system-dependencies", action="store_true",
                        help="also inspect the host libraries resolved by ldd for each packaged ELF")
    parser.add_argument("roots", nargs="+", type=Path, help="staged SDK, JNI, wheel extraction, or package paths")
    args = parser.parse_args()
    try:
        maximum_parts = tuple(int(part) for part in args.max_glibc.split("."))
        if len(maximum_parts) not in (2, 3) or any(part < 0 for part in maximum_parts):
            raise ValueError
    except ValueError:
        parser.error("--max-glibc must be MAJOR.MINOR or MAJOR.MINOR.PATCH")
    maximum = (*maximum_parts, 0) if len(maximum_parts) == 2 else maximum_parts

    files: set[Path] = set()
    for root in args.roots:
        if not root.exists():
            parser.error(f"path does not exist: {root}")
        files.update(path for path in ([root] if root.is_file() else root.rglob("*")) if path.is_file())
    elf_files = {path for path in files if is_elf(path)}
    if args.include_system_dependencies:
        for path in sorted(elf_files):
            try:
                result = subprocess.run([args.ldd, str(path)], check=True, capture_output=True, text=True)
            except (OSError, subprocess.CalledProcessError) as error:
                parser.error(f"cannot resolve dependencies for {path}: {error}")
            if "not found" in result.stdout:
                parser.error(f"unresolved dependency for {path}:\n{result.stdout}")
            for match in re.finditer(r"=>\s+(/[^\s]+)", result.stdout):
                dependency = Path(match.group(1)).resolve()
                if dependency.is_file():
                    files.add(dependency)
    elf_files.update(path for path in files if is_elf(path))
    errors = [error for path in sorted(elf_files) for error in audit(path, args.readelf, maximum)]
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    count = len(elf_files)
    if count == 0:
        print("No ELF shared objects found in the supplied paths", file=sys.stderr)
        return 1
    print(f"Audited {count} ELF files; all GLIBC requirements are at most {args.max_glibc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

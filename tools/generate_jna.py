#!/usr/bin/env python3
"""Generate the JNA ABI bindings from include/cryptseal/cryptseal.h."""

from __future__ import annotations

import hashlib
import os
import argparse
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from generate_abi_values import contract


ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.12"
JAR_NAME = f"jnaerator-{VERSION}-shaded.jar"
JAR_URLS = tuple(
    f"{origin}/maven2/com/nativelibs4java/jnaerator/{VERSION}/{JAR_NAME}"
    for origin in ("https://repo.maven.apache.org", "https://repo1.maven.org")
)
DESTINATION = ROOT / "build" / "deps" / JAR_NAME
HASH_FILE = ROOT / "tools" / "jnaerator.sha256"
ARGS_FILE = ROOT / "tools" / "jnaerator.args"
GENERATED = ROOT / "jvm" / "jna" / "build" / "generated" / "java"


def pinned_hash() -> str:
    return HASH_FILE.read_text(encoding="ascii").split()[0].lower()


def ensure_generator() -> Path:
    expected = pinned_hash()
    DESTINATION.parent.mkdir(parents=True, exist_ok=True)
    if DESTINATION.exists() and hashlib.sha256(DESTINATION.read_bytes()).hexdigest() == expected:
        return DESTINATION
    failures = []
    for url in JAR_URLS:
        handle, name = tempfile.mkstemp(prefix=JAR_NAME + ".", suffix=".part",
                                        dir=DESTINATION.parent)
        os.close(handle)
        temporary = Path(name)
        try:
            with urllib.request.urlopen(url, timeout=30) as response, temporary.open("wb") as output:
                shutil.copyfileobj(response, output)
            actual = hashlib.sha256(temporary.read_bytes()).hexdigest()
            if actual != expected:
                raise RuntimeError(f"JNAerator SHA-256 mismatch from {url}: expected {expected}, got {actual}")
            temporary.replace(DESTINATION)
            return DESTINATION
        except (urllib.error.URLError, TimeoutError) as error:
            failures.append(f"{url}: {error}")
        finally:
            temporary.unlink(missing_ok=True)
    raise RuntimeError("Could not download pinned JNAerator:\n" + "\n".join(failures))


def java_command(override: str | None = None) -> str:
    if override:
        return override
    generator_java = os.environ.get("CRYPTSEAL_JNAERATOR_JAVA")
    if generator_java:
        return generator_java
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidate = Path(java_home) / "bin" / ("java.exe" if os.name == "nt" else "java")
        if candidate.exists():
            return str(candidate)
    executable = shutil.which("java")
    if executable:
        return executable
    raise RuntimeError("A Java runtime is required to run JNAerator")


def signatures() -> dict[str, tuple[str, list[str]]]:
    header = '\n'.join((ROOT / 'include/cryptseal' / name).read_text(encoding='utf-8')
                       for name in (ROOT / 'cmake/public-headers.txt').read_text().splitlines())
    header = re.sub(r'/\*.*?\*/', '', header, flags=re.S)

    def mapped(declaration: str, parameter: bool) -> str:
        declaration = re.sub(r'\bconst\b', '', declaration).strip()
        if parameter:
            declaration = re.sub(r'\b\w+\s*$', '', declaration).strip()
        declaration = re.sub(r'\s+', '', declaration)
        types = {'void': 'void', 'uint32_t': 'int', 'uint64_t': 'long', 'cs_status': 'int', 'size_t': 'long',
                 'cs_operation*': 'Pointer', 'cs_operation**': 'PointerByReference',
                 'char*': 'Pointer', 'uint8_t*': 'Pointer', 'cs_key*': 'Pointer',
                 'cs_signing_key*': 'Pointer', 'cs_key**': 'PointerByReference',
                 'cs_signing_key**': 'PointerByReference', 'cs_capabilities*': 'cs_capabilities',
                 'cs_buffer*': 'cs_buffer', 'uint32_t*': 'IntByReference'}
        if declaration not in types:
            raise RuntimeError(f'Unsupported C declaration in JNA contract: {declaration}')
        return types[declaration]

    result = {}
    for match in re.finditer(r'CS_API\s+([^;]*?)\b(cs_\w+)\s*\(([^;]*?)\)\s*;', header):
        parameters = [] if match[3].strip() == 'void' else match[3].split(',')
        result[match[2]] = (mapped(match[1], False), [mapped(p, True) for p in parameters])
    if not result:
        raise RuntimeError('No public C declarations found')
    return result


def normalize(generated: Path) -> None:
    # JNAerator 0.12 emits NativeLong for size_t. Cryptseal's packaged native
    # artifacts are 64-bit only, so the ABI mapping must use Java long on all
    # supported operating systems (including Windows, where C long is 32-bit).
    expected = signatures()
    seen = set()
    root_forms = (str(ROOT), str(ROOT).replace("\\", "/"))
    for source in sorted(generated.rglob("*.java")):
        text = source.read_text(encoding="utf-8")
        text = text.replace("import com.sun.jna.NativeLong;\n", "")
        if source.name == 'cs_buffer.java':
            for old, new in [('public NativeLong size;', 'public long size;'),
                             ('cs_buffer(Pointer data, NativeLong size)', 'cs_buffer(Pointer data, long size)')]:
                if text.count(old) != 1:
                    raise RuntimeError(f'Unexpected generated cs_buffer mapping: {old}')
                text = text.replace(old, new)
        text = text.replace("List<? >", "List<String>")
        text = re.sub(r'(public static final int CS_\w+ = )\(int\)', r'\1', text)
        text = text.replace("@see cs_status", "@see CryptsealLibrary.cs_status")
        text = text.replace("import java.nio.ByteBuffer;\n", "").replace("import java.nio.IntBuffer;\n", "")
        lines = []
        for line in text.splitlines():
            if line.strip() == "@Deprecated":
                continue
            method = re.fullmatch(r'\s*(\w+)\s+(cs_\w+)\(([^)]*)\);', line)
            if method:
                name = method[2]
                if name not in expected:
                    raise RuntimeError(f'Unexpected generated C function: {name}')
                actual = [p.strip().split()[0] for p in method[3].split(',')] if method[3] else []
                result, parameters = expected[name]
                normalized = ['long' if p == 'NativeLong' else p for p in actual]
                if method[1] != result or len(actual) != len(parameters):
                    raise RuntimeError(f'Unexpected generated signature: {line}')
                alternatives = {'Pointer': {'PointerByReference', 'String', 'ByteBuffer'},
                                'IntByReference': {'IntBuffer'}}
                if normalized != parameters:
                    if all(a == e or a in alternatives.get(e, set()) for a, e in zip(normalized, parameters)):
                        continue
                    raise RuntimeError(f'Unrecognized JNAerator overload: {line}')
                if name in seen:
                    raise RuntimeError(f'Duplicate canonical JNA signature: {name}')
                seen.add(name)
                line = re.sub(r'\bNativeLong\b', 'long', line)
            lines.append(line)
        text = "\n".join(lines) + "\n"
        if re.search(r'\bNativeLong\b|\bByteBuffer\b|\bIntBuffer\b', text):
            raise RuntimeError(f'Unnormalized JNAerator type in {source.name}')
        if source.name == 'cs_capabilities.java':
            fields = contract()[1]
            actual = re.findall(r'public int (\w+);', text)
            order = re.search(r'return Arrays.asList\(([^)]+)\)', text)
            if actual != fields or not order or re.findall(r'"(\w+)"', order[1]) != fields:
                raise RuntimeError('Generated capability layout differs from the C contract')
        for root_form in root_forms:
            text = text.replace(root_form, "")
        source.write_text(text, encoding="utf-8", newline="\n")
    if expected.keys() != seen:
        raise RuntimeError(f'JNAerator omitted C ABI functions: {sorted(expected.keys() - seen)}')


def run_generator(jar: Path, java: str, generated: Path) -> None:
    default_output_arg = "$(DIR)/../jvm/jna/build/generated/java"
    if generated == GENERATED:
        args_file = ARGS_FILE
    else:
        handle, temporary_name = tempfile.mkstemp(prefix="jnaerator-run-", suffix=".args",
                                                   dir=ARGS_FILE.parent, text=True)
        os.close(handle)
        args_file = Path(temporary_name)
        text = ARGS_FILE.read_text(encoding="utf-8")
        text = text.replace(default_output_arg, str(generated))
        args_file.write_text(text, encoding="utf-8", newline="\n")
    try:
        subprocess.run([java, "-jar", str(jar), f"@{args_file}"], cwd=ROOT, check=True)
    finally:
        if args_file != ARGS_FILE:
            args_file.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare fresh output with the last build's generated bindings")
    parser.add_argument("--java", help="Java executable to run JNAerator")
    parser.add_argument("--output", type=Path, help="generated source directory (default: jvm/jna/build/generated/java)")
    args = parser.parse_args()
    generated = args.output if args.output else GENERATED
    if not generated.is_absolute():
        generated = ROOT / generated
    jar = ensure_generator()
    # Generate in isolation so a failed run cannot leave partial or obsolete Java
    # classes in the compiler's input directory.
    with tempfile.TemporaryDirectory(prefix="cryptseal-jna-") as temporary:
        check_generated = Path(temporary) / "java"
        run_generator(jar, java_command(args.java), check_generated)
        normalize(check_generated)
        if args.check:
            expected = {p.relative_to(generated): p.read_bytes() for p in generated.rglob("*.java")}
            actual = {p.relative_to(check_generated): p.read_bytes() for p in check_generated.rglob("*.java")}
            if expected != actual:
                missing = sorted(str(path) for path in expected.keys() - actual.keys())
                extra = sorted(str(path) for path in actual.keys() - expected.keys())
                changed = sorted(str(path) for path in expected.keys() & actual.keys()
                                 if expected[path] != actual[path])
                raise RuntimeError(f"generated bindings differ (missing={missing}, extra={extra}, changed={changed})")
        else:
            generated.mkdir(parents=True, exist_ok=True)
            for old in generated.rglob('*.java'):
                old.unlink()
            shutil.copytree(check_generated, generated, dirs_exist_ok=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"JNA binding generation failed: {error}", file=sys.stderr)
        raise SystemExit(1)

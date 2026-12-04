"""Compile and execute the same example sources embedded in the documentation.

Native executables link a separately composed fixture. Python and JVM packages
are copied into an isolated work directory before replacing their native library.
No production authentication prompts are opened by these checks.
"""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def run(command, cwd, env, succeeds=True):
    result = subprocess.run([str(x) for x in command], cwd=cwd, env=env,
                            text=True, capture_output=True, timeout=60)
    if (result.returncode == 0) != succeeds:
        raise RuntimeError(f'{command}\nexit={result.returncode}\n'
                           + result.stdout + result.stderr)
    return result.stdout


def scenario(commands, work, env, signing=True):
    for language, programs in commands.items():
        directory = work / language
        directory.mkdir(parents=True, exist_ok=True)
        run(programs['probe'], directory, env)
        run(programs['policy'], directory, env)
        assert 'Round trip OK' in run(programs['roundtrip'], directory, env)
        run(programs['vault'] + ['init'], directory, env)
        assert 'Recovered setting OK' in run(programs['vault'] + ['read'], directory, env)
        reference = (directory / 'key.ref').read_bytes()
        ciphertext = (directory / 'record.cse').read_bytes()
        run(programs['vault'] + ['init'], directory, env, succeeds=False)
        assert (directory / 'key.ref').read_bytes() == reference
        assert (directory / 'record.cse').read_bytes() == ciphertext
        changed = bytearray(ciphertext)
        changed[-1] ^= 1
        (directory / 'record.cse').write_bytes(changed)
        run(programs['vault'] + ['read'], directory, env, succeeds=False)
        assert (directory / 'record.cse').read_bytes() == changed
        (directory / 'record.cse').write_bytes(ciphertext)
        (directory / 'key.ref').unlink()
        run(programs['vault'] + ['read'], directory, env, succeeds=False)
        assert not (directory / 'key.ref').exists()
        (directory / 'key.ref').write_bytes(reference)
        if language != 'c':
            assert 'System authentication' in run(programs['vault'] + ['providers'], directory, env)
            assert 'Recovered setting OK' in run(
                programs['vault'] + ['provider-read', '0'], directory, env)
            selected = directory / 'provider-selection'
            selected.mkdir()
            run(programs['vault'] + ['provider-init', '9999'], selected, env, succeeds=False)
            run(programs['vault'] + ['provider-init', '0', '--pin'], selected, env, succeeds=False)
            assert not (selected / 'key.ref').exists()
            assert not (selected / 'record.cse').exists()
            run(programs['vault'] + ['provider-init', '0'], selected, env)
            assert 'Recovered setting OK' in run(programs['vault'] + ['read'], selected, env)
        if signing:
            run(programs['signing'] + ['init'], directory, env)
            run(programs['signing'] + ['sign'], directory, env)
            verifier = directory / 'offline'
            verifier.mkdir()
            for name in ['public.der', 'algorithm.txt', 'message.bin', 'signature.bin']:
                shutil.copyfile(directory / name, verifier / name)
            assert not (verifier / 'signing.ref').exists()
            assert 'Signature valid' in run(programs['signing'] + ['verify'], verifier, env)
            signature = bytearray((verifier / 'signature.bin').read_bytes())
            signature[-1] ^= 1
            (verifier / 'signature.bin').write_bytes(signature)
            run(programs['signing'] + ['verify'], verifier, env, succeeds=False)
        print(f'{language}: separate-process storage, refusal and tamper checks passed'
              + ('; signing and offline verification passed' if signing else ''))
    # Check that every language uses the same public binary contract and AAD.
    for programs in commands.values():
        for language in commands:
            run(programs['vault'] + ['read'], work / language, env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-bin', type=Path)
    parser.add_argument('--python-package', type=Path)
    parser.add_argument('--jar', type=Path)
    parser.add_argument('--fixture-library', type=Path)
    parser.add_argument('--fixture', type=Path, help='Installed test-fixture component root')
    parser.add_argument('--kotlin-compiler-dir', type=Path)
    parser.add_argument('--jna-classpath')
    parser.add_argument('--storage-only', action='store_true')
    parser.add_argument('--work', required=True, type=Path)
    args = parser.parse_args()
    if args.fixture and not args.fixture_library:
        name = 'cryptseal.dll' if os.name == 'nt' else ('libcryptseal.dylib' if sys.platform == 'darwin' else 'libcryptseal.so')
        matches = list(args.fixture.resolve().rglob(name))
        if len(matches) != 1:
            parser.error('Expected exactly one installed fixture library')
        args.fixture_library = matches[0]
    work = args.work.resolve()
    # Each invocation uses a fresh directory, preserving older failure evidence.
    import tempfile
    work.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='run-', dir=work))
    env = os.environ.copy()
    commands = {}
    if args.native_bin:
        for language in ['c', 'cpp']:
            commands[language] = {name: [str(args.native_bin.resolve() /
                f'cryptseal-docs-fixture-{language}-{name}{".exe" if os.name == "nt" else ""}')]
                for name in ['probe', 'roundtrip', 'vault', 'signing', 'policy']}
    if args.python_package:
        if not args.fixture_library:
            parser.error('--python-package requires --fixture-library')
        directory = work / 'python-sdk'
        shutil.copytree(args.python_package.resolve() / 'cryptseal', directory / 'cryptseal')
        name = 'cryptseal.dll' if os.name == 'nt' else ('libcryptseal.dylib' if sys.platform == 'darwin' else 'libcryptseal.so')
        shutil.copyfile(args.fixture_library.resolve(), directory / 'cryptseal' / name)
        env['PYTHONPATH'] = str(directory)
        commands['python'] = {name: [sys.executable, str(ROOT / 'examples/docs/python' / f'{name}.py')]
                              for name in ['probe', 'roundtrip', 'vault', 'signing', 'policy']}
    if args.jar:
        if not args.fixture_library or not args.kotlin_compiler_dir:
            parser.error('--jar requires --fixture-library and --kotlin-compiler-dir')
        java = Path(os.environ['JAVA_HOME']) / 'bin' / ('java.exe' if os.name == 'nt' else 'java') if os.environ.get('JAVA_HOME') else Path(shutil.which('java') or '')
        javac = java.with_name('javac.exe' if os.name == 'nt' else 'javac')
        jar = work / 'fixture.jar'
        os_name = 'windows' if os.name == 'nt' else ('macos' if sys.platform == 'darwin' else 'linux')
        arch = 'aarch64' if platform.machine().lower() in ('aarch64', 'arm64') else 'x86_64'
        library_name = 'cryptseal.dll' if os.name == 'nt' else ('libcryptseal.dylib' if sys.platform == 'darwin' else 'libcryptseal.so')
        resource = f'META-INF/cryptseal/{os_name}-{arch}/{library_name}'
        with zipfile.ZipFile(args.jar) as source, zipfile.ZipFile(jar, 'w') as destination:
            for entry in source.infolist():
                destination.writestr(entry, args.fixture_library.read_bytes() if entry.filename == resource else source.read(entry))
            if resource not in source.namelist():
                raise RuntimeError(f'Native resource missing: {resource}')
        classes = work / 'java-classes'
        classes.mkdir()
        run([javac, '-cp', jar, '-d', classes, *sorted((ROOT / 'examples/docs/java').glob('*.java'))], work, env)
        classpath = os.pathsep.join([str(classes), str(jar)] + ([args.jna_classpath] if args.jna_classpath else []))
        options = ['-Dcryptseal.binding=' + ('jna' if args.jna_classpath else 'jni')]
        commands['java'] = {name: [str(java), *options, '-cp', classpath, main]
                            for name, main in [('probe','Probe'),('roundtrip','ProtectData'),('vault','Vault'),('signing','Signing'),('policy','Policy')]}
        patterns = ['kotlin-compiler-embeddable-*.jar', 'kotlin-stdlib-*.jar',
                    'kotlin-reflect-*.jar', 'trove4j-*.jar', 'annotations-*.jar',
                    'kotlinx-coroutines-core-jvm-*.jar']
        jars = sorted({p.resolve() for pattern in patterns for p in args.kotlin_compiler_dir.rglob(pattern)})
        if not any('kotlin-compiler-embeddable-' in p.name for p in jars):
            raise RuntimeError('Kotlin compiler not found in Gradle distribution')
        compiler = os.pathsep.join(str(p.resolve()) for p in jars)
        stdlib = next(p for p in jars if p.name.startswith('kotlin-stdlib-') and not p.name.startswith('kotlin-stdlib-jdk'))
        commands['kotlin'] = {}
        for name, main in [('probe','Probe'),('roundtrip','Roundtrip'),('vault','Vault'),('signing','Signing'),('policy','Policy')]:
            output = work / f'{name}-kotlin.jar'
            run([java, '-cp', compiler, 'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler',
                 '-no-stdlib', '-no-reflect', '-jvm-target', '21',
                 '-cp', os.pathsep.join([str(jar), str(stdlib)]), '-d', output,
                 ROOT / 'examples/docs/kotlin' / f'{main}.kt',
                 ROOT / 'examples/docs/kotlin/ExampleFiles.kt'], work, env)
            cp = os.pathsep.join([str(output), str(stdlib), classpath])
            commands['kotlin'][name] = [str(java), *options, '-cp', cp, main + 'Kt']
    if not commands:
        parser.error('Select at least one set of examples')
    scenario(commands, work, env, not args.storage_only)


if __name__ == '__main__':
    main()

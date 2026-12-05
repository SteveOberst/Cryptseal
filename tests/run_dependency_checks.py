"""Resolve the documented Gradle and CMake dependencies from staged release assets.

Only the download base changes to a local repository. Coordinates, version,
Ivy descriptors, transitive dependencies, and application sources are unchanged.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
from release_version import read_version


def run(command, cwd, transport=None):
    result = subprocess.run([str(x) for x in command], cwd=cwd, text=True,
                            capture_output=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f'{command}\n{result.stdout}\n{result.stderr}')
    if transport and f'Transport: {transport}' not in result.stdout:
        raise AssertionError(f'Consumer did not load expected {transport} transport:\n{result.stdout}')
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', required=True, type=Path, help='Packaged JVM release assets')
    parser.add_argument('--native-sdk', type=Path, help='Installed native SDK for the FetchContent example')
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--offline', action='store_true', help='Use already cached third-party Gradle dependencies')
    args = parser.parse_args()
    version = read_version()
    args.work.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='run-', dir=args.work.resolve()))
    repository = work/'releases'/('v'+version)
    repository.mkdir(parents=True)
    for path in args.assets.glob('*'):
        if path.is_file(): shutil.copyfile(path, repository/path.name)
    consumer = work/'jvm'
    shutil.copytree(ROOT/'examples/dependency/jvm', consumer)
    for path in consumer.glob('*.kts'):
        text = path.read_text(encoding='utf-8').replace('@CRYPTSEAL_VERSION@', version)
        text = text.replace('https://github.com/SteveOberst/Cryptseal',
                            repository.parent.as_uri())
        text = text.replace('"$releases/releases/download"', 'releases')
        path.write_text(text, encoding='utf-8', newline='\n')
    gradle = [str(ROOT/'jvm/gradlew.bat')] if os.name == 'nt' else ['bash', str(ROOT/'jvm/gradlew')]
    command = [*gradle, '--no-daemon', '-p', str(consumer)]
    if args.offline: command.append('--offline')
    for transport in ('jni', 'jna'):
        output = run([*command, 'run', '-PcryptsealTransport='+transport], ROOT, transport)
        if 'Storage:' not in output or 'Signing:' not in output:
            raise AssertionError('The release consumer did not complete its probes')
        print(f'Gradle: separate {transport} dependency resolved and application probes passed')
    output = run([*command, 'run', '-PcryptsealCompact=true'], ROOT, 'jni')
    if 'Storage:' not in output or 'Signing:' not in output:
        raise AssertionError('The compact release consumer did not complete its probes')
    print('Gradle: the compact JNI classifier resolved and application probes passed')
    if args.native_sdk:
        consumer = work/'native'
        shutil.copytree(ROOT/'examples/dependency/native', consumer)
        source = consumer/'CMakeLists.txt'
        source.write_text(source.read_text(encoding='utf-8').replace('@CRYPTSEAL_VERSION@', version),
                          encoding='utf-8', newline='\n')
        build = work/'native-build'
        run(['cmake', '-S', consumer, '-B', build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Release',
             '-DFETCHCONTENT_SOURCE_DIR_CRYPTSEAL_SDK='+str(args.native_sdk.resolve())], ROOT)
        run(['cmake', '--build', build], ROOT)
        program = build/('my_app.exe' if os.name == 'nt' else 'my_app')
        if 'Storage candidate:' not in run([program], build):
            raise AssertionError('CMake release consumer did not complete its probe')
        print('CMake: documented FetchContent consumer linked and its probe passed')


if __name__ == '__main__': main()

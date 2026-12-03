"""Check commit candidates or the exact Git index without printing secret values."""
import argparse
import hashlib
from pathlib import Path, PurePosixPath
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = 'jvm/gradle/wrapper/gradle-wrapper.jar'
BINARY_ASSETS = {WRAPPER, 'docs/public/brand/cryptseal-logo.png',
                 'docs/public/brand/cryptseal-banner.png'}
LOCAL_PARTS = {'build', 'dist', 'target', 'node_modules', '.venv', '.cache', '.idea',
               '.gradle', '__pycache__', '.codex', '.agents', '.aws', 'design'}
LOCAL_SUFFIXES = {'.dll', '.exe', '.pdb', '.obj', '.o', '.a', '.lib', '.dylib',
                  '.so', '.whl', '.log', '.ref', '.cse', '.pfx', '.p12', '.pem',
                  '.key', '.simkey', '.dmp', '.pyc'}
SECRETS = {
    'private key': rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
    'GitHub token': rb'\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b',
    'AWS access key': rb'\bAKIA[0-9A-Z]{16}\b',
}


def path_problem(name):
    path = PurePosixPath(name)
    if name.startswith('tools/generated/'):
        return 'generated AST cache belongs in a build directory'
    if LOCAL_PARTS.intersection(path.parts) or path.suffix.lower() in LOCAL_SUFFIXES:
        return 'local/build/credential artifact'
    if path.name.startswith('.env') and path.name != '.env.example':
        return 'local environment file'
    if path.suffix == '.jar' and name != WRAPPER:
        return 'generated JAR (only the pinned Gradle wrapper is committed)'
    return None


def content_problem(name, data):
    if re.search(rb'^\s*(?://|#) Generated (?:by tools/generate_|from the C ABI|from the C\+\+ API)',
                 data[:250], re.M):
        return 'generated SDK source belongs in a build directory'
    if name.lower() == 'changelog.md' and re.search(rb'^##\s+Unreleased\b', data, re.M | re.I):
        return 'manual Unreleased section conflicts with release-please ownership'
    if name not in BINARY_ASSETS and b'\0' in data[:4096]:
        return 'unexpected binary asset'
    if len(data) > 1024 * 1024 and name not in BINARY_ASSETS:
        return 'unexpected file larger than 1 MiB'
    if name not in BINARY_ASSETS:
        for kind, pattern in SECRETS.items():
            if re.search(pattern, data):
                return kind + ' pattern (value redacted)'
    return None


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def check(staged=False):
    arguments = ['ls-files', '-z'] if staged else [
        'ls-files', '--cached', '--others', '--exclude-standard', '-z']
    names = sorted(set(git(*arguments).decode().split('\0')) - {''})
    problems = []
    contents = {}
    for name in names:
        if not staged and not (ROOT / name).is_file():
            continue
        data = git('show', ':' + name) if staged else (ROOT / name).read_bytes()
        contents[name] = data
        problem = path_problem(name) or content_problem(name, data)
        if problem:
            problems.append(f'{name}: {problem}')
    if WRAPPER in contents:
        expected = contents['tools/gradle-wrapper.sha256'].decode().split()[0]
        if hashlib.sha256(contents[WRAPPER]).hexdigest() != expected:
            problems.append('Gradle wrapper differs from its pinned official checksum')
    for name, data in contents.items():
        if name.startswith('.github/workflows/') and name.endswith(('.yml', '.yaml')):
            for value in re.findall(r'(?m)^\s*-?\s*uses:\s*(\S+)', data.decode()):
                if not value.startswith('./') and not re.fullmatch(r'[\w.-]+/[\w./-]+@[0-9a-f]{40}', value):
                    problems.append(f'{name}: action is not pinned to a full commit: {value}')
    if problems:
        raise ValueError('\n'.join(problems))
    print(f'Checked {len(contents)} ' + ('staged files' if staged else 'commit candidates')
          + ': paths, binary allowlist, common secret patterns, wrapper hash and action pins')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--staged', action='store_true', help='Read exact index contents')
    check(parser.parse_args().staged)

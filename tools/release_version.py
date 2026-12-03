"""Map the repository release version to native/JVM and Python package versions."""
import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PATTERN = re.compile(
    r'(?P<base>(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))'
    r'(?:-(?P<stage>alpha|beta|rc)\.(?P<number>0|[1-9][0-9]*))?'
)


def parse(version):
    match = PATTERN.fullmatch(version)
    if match is None:
        raise ValueError('Expected MAJOR.MINOR.PATCH with optional -alpha.N, -beta.N or -rc.N')
    return match


def python_version(version):
    match = parse(version)
    stage = match['stage']
    return match['base'] + (dict(alpha='a', beta='b', rc='rc')[stage] + match['number'] if stage else '')


def read_version():
    version = (ROOT / 'version.txt').read_text(encoding='utf-8').strip()
    parse(version)
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--format', choices=('release', 'python', 'native'), default='release')
    args = parser.parse_args()
    version = read_version()
    print(python_version(version) if args.format == 'python' else
          parse(version)['base'] if args.format == 'native' else version)


if __name__ == '__main__':
    main()

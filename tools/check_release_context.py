"""Validate the immutable source of artifacts used to resume a draft upload."""
import argparse
import json
from pathlib import Path
import re


def validate_run(run, sha):
    if re.fullmatch(r'[0-9a-f]{40}', sha) is None:
        raise ValueError('Expected the full release commit SHA')
    if (run.get('head_branch') != 'main' or run.get('head_sha') != sha or
            run.get('event') not in ('push', 'workflow_dispatch') or
            run.get('status') != 'completed'):
        raise ValueError('Artifacts must come from a completed main-branch build at the release commit')
    path = run.get('path')
    if path == '.github/workflows/ci.yml':
        if run.get('conclusion') != 'success':
            raise ValueError('Standalone CI must have succeeded')
    elif path == '.github/workflows/release.yml':
        # A failed draft upload can be resumed from the successful CI artifacts
        # in that same Release run. Collection still requires every checked SDK,
        # wheel and JVM artifacts with matching metadata and checksums.
        if run.get('conclusion') not in ('success', 'failure'):
            raise ValueError('Canceled or incomplete release runs cannot supply artifacts')
    else:
        raise ValueError('Artifacts must come from the CI or Release workflow file')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-json', required=True, type=Path)
    parser.add_argument('--sha', required=True)
    args = parser.parse_args()
    validate_run(json.loads(args.run_json.read_text(encoding='utf-8')), args.sha)


if __name__ == '__main__':
    main()

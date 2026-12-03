#!/usr/bin/env python3
"""Upload release files without replacing any pre-existing asset."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Callable


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def gh(args: list[str]) -> str:
    result = subprocess.run(["gh", *args], check=True, capture_output=True, text=True)
    return result.stdout


def require_draft(release: dict) -> None:
    if release.get('isDraft') is not True:
        raise ValueError('Asset upload requires a draft release; published releases are immutable here')


def upload_assets(
    repo: str,
    tag: str,
    asset_dir: Path,
    list_assets: Callable[[str, str], set[str]],
    download_asset: Callable[[str, str, str, Path], Path],
    upload: Callable[[str, str, list[Path]], None],
) -> list[str]:
    assets = sorted((p for p in asset_dir.iterdir() if p.is_file()), key=lambda p: p.name)
    if not assets:
        raise ValueError(f"no release assets found in {asset_dir}")
    existing = list_assets(repo, tag)
    pending = []
    skipped = []
    with tempfile.TemporaryDirectory(prefix="cryptseal-release-assets-") as temp_name:
        temp = Path(temp_name)
        for asset in assets:
            if asset.name not in existing:
                pending.append(asset)
                continue
            remote = download_asset(repo, tag, asset.name, temp)
            if not remote.is_file():
                raise ValueError(f"could not retrieve existing release asset for comparison: {asset.name}")
            if sha256(remote) != sha256(asset):
                raise ValueError(f"release asset already exists with different bytes: {asset.name}")
            skipped.append(asset.name)
    if pending:
        upload(repo, tag, pending)
    return skipped


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--asset-dir", required=True, type=Path)
    args = parser.parse_args()

    def list_assets(repo: str, tag: str) -> set[str]:
        output = gh(["release", "view", tag, "--repo", repo, "--json", "assets", "--jq", ".assets[].name"])
        return {line for line in output.splitlines() if line}

    def download_asset(repo: str, tag: str, name: str, destination: Path) -> Path:
        gh(["release", "download", tag, "--repo", repo, "--pattern", name, "--dir", str(destination)])
        return destination / name

    def upload(repo: str, tag: str, files: list[Path]) -> None:
        gh(["release", "upload", tag, *(str(p) for p in files), "--repo", repo])

    try:
        require_draft(json.loads(gh(['release', 'view', args.tag, '--repo', args.repo,
                                    '--json', 'isDraft'])))
        skipped = upload_assets(args.repo, args.tag, args.asset_dir, list_assets, download_asset, upload)
        print(f"Uploaded new assets; skipped identical existing assets: {len(skipped)}")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"release upload error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

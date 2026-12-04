#!/usr/bin/env python3
"""Prepare the pinned OpenSSL 3.5 source dependency; no downloads or builds.

Run with Python 3.12+ on a reviewed source checkout. Refuses existing output,
validates the upstream revision, applies tracked patches and overlays provider
sources. Does not invoke repository agent/context instructions.
"""
import argparse
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

OPENSSL_REVISION = "636dfadc70ce26f2473870570bfd9ec352806b1d"


def prepare(upstream, output, root):
    revision = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
    if revision != OPENSSL_REVISION:
        raise ValueError("Expected official openssl-3.5.0 revision " + OPENSSL_REVISION)
    if output.exists():
        raise ValueError("Refusing to overwrite an existing dependency tree")
    output.parent.mkdir(parents=True, exist_ok=True)
    # A failed patch must leave no destination that prevents a clean retry.
    with tempfile.TemporaryDirectory(prefix=".openssl-prepare-", dir=output.parent) as temporary:
        staged = Path(temporary) / "source"
        staged.mkdir()
        with tempfile.TemporaryFile() as archive:
            subprocess.run(["git", "-C", str(upstream), "archive", "HEAD"], stdout=archive, check=True)
            archive.seek(0)
            with tarfile.open(fileobj=archive) as source:
                source.extractall(staged, filter="data")
        patches = sorted((root / "scripts/openssl/openssl-3.5.0").rglob("*.patch"))
        for patch in patches:
            path = patch.relative_to(root / "scripts/openssl/openssl-3.5.0").as_posix()[:-6]
            subprocess.run(["patch", "--batch", "--forward", str(staged / path), str(patch)], check=True)
        shutil.copytree(root / "src/openssl_wrapper/versions/openssl-3.5.0", staged, dirs_exist_ok=True)
        staged.rename(output)
    print("Prepared", len(patches), "patches at upstream", revision)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    prepare(args.upstream.resolve(), args.output or root / "thirdparty/openssl-3.5.0", root)

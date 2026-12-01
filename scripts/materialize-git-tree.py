#!/usr/bin/env python3
"""Materialize a Git tree from raw blobs without checkout filters."""

from __future__ import annotations

import hashlib
import os
import pathlib
import subprocess
import sys
from typing import NoReturn


def fail(message: str) -> NoReturn:
    raise SystemExit(message)


def git_environment() -> dict[str, str]:
    environment = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith("GIT_")
    }
    environment["GIT_CONFIG_NOSYSTEM"] = "1"
    environment["GIT_CONFIG_GLOBAL"] = os.devnull
    return environment


def run_git(repository: pathlib.Path, *arguments: str) -> bytes:
    result = subprocess.run(
        [
            "git",
            "--no-replace-objects",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.excludesFile=/dev/null",
            "-C",
            os.fspath(repository),
            *arguments,
        ],
        env=git_environment(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        fail(detail or f"git {' '.join(arguments)} failed")
    return result.stdout


def safe_tree_path(raw_path: bytes) -> pathlib.PurePosixPath:
    if not raw_path or raw_path.startswith(b"/"):
        fail("Git tree contains an unsafe empty or absolute path.")
    components = raw_path.split(b"/")
    if any(component in (b"", b".", b"..") for component in components):
        fail("Git tree contains an unsafe path component.")
    if any(b"\\" in component or b":" in component for component in components):
        fail("Git tree contains a path that is unsafe on Windows.")
    reserved = {b"CON", b"PRN", b"AUX", b"NUL"}
    reserved.update(f"COM{number}".encode("ascii") for number in range(1, 10))
    reserved.update(f"LPT{number}".encode("ascii") for number in range(1, 10))
    for component in components:
        if component.endswith((b" ", b".")) or component.split(b".", 1)[0].upper() in reserved:
            fail("Git tree contains a path that is unsafe on Windows.")
    return pathlib.PurePosixPath(os.fsdecode(raw_path))


def blob_digest(object_format: str, data: bytes) -> str:
    try:
        digest = hashlib.new(object_format)
    except ValueError:
        fail(f"Unsupported Git object format: {object_format}")
    digest.update(f"blob {len(data)}\0".encode("ascii"))
    digest.update(data)
    return digest.hexdigest()


def main() -> None:
    if len(sys.argv) != 4:
        fail("Usage: materialize-git-tree.py <repository> <tree> <output-directory>")

    repository = pathlib.Path(sys.argv[1]).resolve()
    tree = sys.argv[2]
    output = pathlib.Path(sys.argv[3]).resolve()
    if not output.is_dir() or any(output.iterdir()):
        fail("Git tree output directory must exist and be empty.")

    object_format = run_git(repository, "rev-parse", "--show-object-format").decode("ascii").strip()
    listing = run_git(repository, "ls-tree", "-rz", "-r", "--full-tree", tree)
    portable_paths: set[str] = set()
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        try:
            metadata, raw_path = entry.split(b"\t", 1)
            mode, object_type, raw_oid = metadata.split(b" ", 2)
        except ValueError:
            fail("Git returned malformed tree metadata.")
        if mode not in (b"100644", b"100755") or object_type != b"blob":
            fail(f"Refusing non-regular Git tree entry: {os.fsdecode(raw_path)}")

        relative = safe_tree_path(raw_path)
        portable_path = relative.as_posix().casefold()
        if portable_path in portable_paths:
            fail(f"Git tree contains case-colliding paths: {relative}")
        portable_paths.add(portable_path)
        destination = output.joinpath(*relative.parts)
        try:
            destination.resolve().relative_to(output)
        except ValueError:
            fail(f"Git tree path escapes the output directory: {relative}")
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        if destination.exists() or destination.is_symlink():
            fail(f"Git tree contains a conflicting path: {relative}")

        oid = raw_oid.decode("ascii")
        data = run_git(repository, "cat-file", "blob", oid)
        if blob_digest(object_format, data) != oid:
            fail(f"Raw Git blob digest mismatch for: {relative}")

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(destination, flags, 0o600)
        with os.fdopen(descriptor, "wb") as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
            installed_mode = 0o755 if mode == b"100755" else 0o644
            if hasattr(os, "fchmod"):
                os.fchmod(target.fileno(), installed_mode)
            else:
                os.chmod(destination, installed_mode)


if __name__ == "__main__":
    main()

"""Build and test the offline release archives under the validation guard.

Set GUARD to guarded-validation.py for per-command containment, or run this
script under the runner's validation guard. Cargo uses only temporary targets.
"""
import gzip
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
with (ROOT / "Cargo.toml").open("rb") as manifest:
    VERSION = tomllib.load(manifest)["workspace"]["package"]["version"]
REQUIRED = {"LICENSE", "NOTICE.md", "README.md", "Cargo.toml", "Cargo.lock", "src/lib.rs"}
MAX_ARCHIVE = 512 * 1024
MAX_TAR = 8 * 1024 * 1024


def cargo(cwd, target, command, *args):
    prefix = []
    if guard := os.environ.get("GUARD"):
        prefix = [
            sys.executable, Path(guard).resolve(),
            "--memory-mib", "8192", "--seconds", "1800", "--",
        ]
    subprocess.run(
        [*prefix, "cargo", command, "--locked", "--offline", "--target-dir", target, *args],
        cwd=cwd, check=True,
    )


def unpack(target, name, destination):
    directory = f"{name}-{VERSION}"
    archive = target / "package" / f"{directory}.crate"
    size = archive.stat().st_size
    if size > MAX_ARCHIVE:
        raise ValueError(f"{archive.name} exceeds {MAX_ARCHIVE} bytes")
    with gzip.open(archive, "rb") as stream:
        data = stream.read(MAX_TAR + 1)
    if len(data) > MAX_TAR:
        raise ValueError(f"{archive.name} expands beyond {MAX_TAR} bytes")
    files = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as package:
        for member in package:
            path = PurePosixPath(member.name)
            if (
                not member.isfile()
                or path.parts[:1] != (directory,)
                or {"..", "proofs", "fuzz"}.intersection(path.parts)
            ):
                raise ValueError(f"{archive.name} contains unexpected entry {member.name!r}")
            files.add(str(path.relative_to(directory)))
        if missing := REQUIRED - files:
            raise ValueError(f"{archive.name} lacks {sorted(missing)}")
        package.extractall(destination, filter="data")
    print(f"{archive.name} verified ({size} bytes, {len(files)} files)", flush=True)
    return destination / directory


def main():
    with tempfile.TemporaryDirectory(prefix="critx-packages-") as tmp:
        work = Path(tmp).resolve()
        if work.is_relative_to(ROOT):
            raise ValueError("package tests require a temporary directory outside the checkout")
        target = work / "target"
        cargo(ROOT, target, "package", "-p", "critx-wire")
        wire = unpack(target, "critx-wire", work)

        # Packaging resolves registry dependencies even with --no-verify.
        # Match the workspace path during packaging to preserve Cargo.lock.
        patch = "patch.crates-io.critx-wire.path=" + json.dumps(
            str(ROOT / "crates/critx-wire"), ensure_ascii=False
        )
        cargo(ROOT, target, "package", "--no-verify", "-p", "critx-protocol", "--config", patch)
        protocol = unpack(target, "critx-protocol", work)

        # Only the extracted packages are available to the standalone tests.
        config = work / ".cargo" / "config.toml"
        config.parent.mkdir()
        config.write_text(
            f"[patch.crates-io]\ncritx-wire = {{ path = {json.dumps(str(wire), ensure_ascii=False)} }}\n",
            encoding="utf-8",
        )
        shutil.copyfile(ROOT / "rust-toolchain.toml", work / "rust-toolchain.toml")
        for features in ("--no-default-features", "--all-features"):
            cargo(protocol, work / "tests", "test", features)


if __name__ == "__main__":
    main()

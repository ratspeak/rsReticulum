#!/usr/bin/env python3
"""Verify the complete CLI archive set before checksumming or publishing it."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import tarfile
import zipfile


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "rsReticulum"
BINS = (
    "rnsd-rs rnstatus-rs rnpath-rs rnid-rs rnprobe-rs rncp-rs rnsh-rs rnodeconf-rs "
    "rnx-rs rnir-rs rnpkg-rs rngit-rs rngcs-rs git-remote-rns"
).split()
DOCS = ("README.md", "LICENSE", "CHANGELOG.md")
PLATFORMS = {
    "linux-x86_64": "tar.gz",
    "linux-aarch64": "tar.gz",
    "macos": "tar.gz",
    "windows-x86_64": "zip",
}
# ELF e_machine, little-endian at offset 18: x86-64 and AArch64.
ELF_MACHINE = {"linux-x86_64": 0x3E, "linux-aarch64": 0xB7}


def verify(directory: Path, tag: str) -> None:
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("expected a vX.Y.Z tag")
    names = {f"{PACKAGE}-{tag}-{platform}.{extension}" for platform, extension in PLATFORMS.items()}
    if {p.name for p in directory.iterdir()} != names:
        raise ValueError("release directory must contain exactly the platform archives")
    for platform, extension in PLATFORMS.items():
        path = directory / f"{PACKAGE}-{tag}-{platform}.{extension}"
        payloads = {}
        if extension == "zip":
            with zipfile.ZipFile(path) as archive:
                for member in archive.infolist():
                    if member.is_dir():
                        continue
                    name = member.filename.replace("\\", "/")
                    if name in payloads:
                        raise ValueError(f"duplicate archive member: {name}")
                    payloads[name] = archive.read(member)
        else:
            with tarfile.open(path) as archive:
                for member in archive.getmembers():
                    if member.isdir():
                        continue
                    if not member.isfile() or member.name in payloads:
                        raise ValueError(f"invalid archive member: {member.name}")
                    if "/bin/" in member.name and not member.mode & 0o111:
                        raise ValueError(f"binary is not executable: {member.name}")
                    stream = archive.extractfile(member)
                    assert stream is not None
                    payloads[member.name] = stream.read()
        suffix = ".exe" if extension == "zip" else ""
        expected = {f"{PACKAGE}/{doc}" for doc in DOCS} | {f"{PACKAGE}/bin/{name}{suffix}" for name in BINS}
        if set(payloads) != expected:
            raise ValueError(f"incorrect file inventory in {path.name}: {sorted(payloads)}")
        for doc in DOCS:
            if payloads[f"{PACKAGE}/{doc}"] != (ROOT / doc).read_bytes():
                raise ValueError(f"{path.name}: {doc} does not match the qualified source")
        for name in BINS:
            data = payloads[f"{PACKAGE}/bin/{name}{suffix}"]
            valid = (
                (data.startswith(b"\x7fELF") and int.from_bytes(data[18:20], "little") == ELF_MACHINE[platform])
                if platform.startswith("linux") else
                data.startswith(b"MZ") if platform.startswith("windows") else
                data[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe")
            )
            if not valid:
                raise ValueError(f"{path.name}: {name} is not a native binary for {platform}")
    checksums = "".join(f"{hashlib.sha256((directory / name).read_bytes()).hexdigest()}  {name}\n" for name in sorted(names))
    (directory / "SHA256SUMS").write_text(checksums)
    print(f"verified {PACKAGE} {tag}: {len(PLATFORMS)} platform archives, native binaries, source documentation, and checksums")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Check the platform release archives, then write SHA256SUMS."
    )
    parser.add_argument("--tag", required=True, help="release version in vX.Y.Z form, as used in archive names")
    parser.add_argument(
        "--directory", type=Path, required=True,
        help="directory containing only the platform archives; SHA256SUMS is written here after validation",
    )
    args = parser.parse_args()
    verify(args.directory, args.tag)


if __name__ == "__main__":
    main()

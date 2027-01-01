#!/usr/bin/env python3
"""Download and verify the official Tor Expert Bundle for the Windows package.

Usage: python scripts/package/fetch-tor.py <destination>
"""
import hashlib
import io
import json
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

VERSION = "16.0.4"
NAME = f"tor-expert-bundle-windows-x86_64-{VERSION}.tar.gz"
SHA256 = "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9"
URLS = [
    f"https://archive.torproject.org/tor-package-archive/torbrowser/{VERSION}/{NAME}",
    f"https://dist.torproject.org/torbrowser/{VERSION}/{NAME}",
]

FILES = {
    "tor/tor.exe": "tor.exe",
    "data/geoip": "geoip",
    "data/geoip6": "geoip6",
    "docs/tor.txt": "licenses/tor.txt",
    "docs/libevent.txt": "licenses/libevent.txt",
    "docs/openssl.txt": "licenses/openssl.txt",
    "docs/zlib.txt": "licenses/zlib.txt",
}


def verify(data: bytes, expected: str = SHA256) -> None:
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise ValueError(f"SHA-256 mismatch for {NAME}: expected {expected}, got {actual}")


def download() -> bytes:
    errors = []
    for url in URLS:
        for attempt in range(3):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Veilcord-build"})
                with urllib.request.urlopen(req, timeout=120) as response:
                    data = response.read()
            except OSError as e:
                errors.append(f"{url}: {e}")
                time.sleep(2 * (attempt + 1))
                continue
            # A checksum mismatch is a security failure, not a reason to try another copy.
            verify(data)
            return data
    raise RuntimeError("Could not download Tor:\n" + "\n".join(errors))


def extract(data: bytes, dest: Path) -> None:
    verify(data)
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for source, target in FILES.items():
            member = archive.getmember(source)
            if not member.isfile():
                raise ValueError(f"{source} is not a regular file")
            f = archive.extractfile(member)
            if f is None:
                raise ValueError(f"{source} cannot be read")
            contents[target] = f.read()
    dest.mkdir(parents=True, exist_ok=True)
    manifest = {"version": VERSION, "archive": NAME, "archive_sha256": SHA256, "files": {}}
    for target, content in contents.items():
        p = dest / target
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
        manifest["files"][target] = hashlib.sha256(content).hexdigest()
    (dest / "bundle.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Tor {VERSION}: verified {NAME} SHA-256 {SHA256}")
    print(f"tor/tor.exe SHA-256 {manifest['files']['tor.exe']}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: fetch-tor.py <destination>")
    extract(download(), Path(sys.argv[1]))

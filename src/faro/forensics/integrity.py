"""Evidence integrity — cryptographic hashing and chain-of-custody manifests.

Generates and verifies SHA-256 manifests compatible with sha256sum.
All hashing is streaming (chunked) to handle large files safely.
"""

from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_file(path: str | Path, chunk_size: int = 1 << 20) -> str:
    """Compute the SHA-256 hash of a file, reading in chunks.

    Args:
        path: Path to the file to hash.
        chunk_size: Bytes to read per iteration (default 1 MiB).

    Returns:
        Hexadecimal digest string (64 hex characters).
    """
    path = Path(path)
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def write_manifest(
    paths: list[str | Path],
    out: str | Path = "evidence/manifest.sha256",
) -> Path:
    """Write a sha256sum-compatible manifest for the given files.

    Each line: ``<sha256>  <relative_path>`` (two spaces between hash and path,
    matching ``sha256sum -c`` output format).

    Args:
        paths: Files to include in the manifest (typically relative paths).
        out: Output path for the manifest file.

    Returns:
        Path to the written manifest.
    """
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = []
    for p in paths:
        file_hash = sha256_file(p)
        lines.append(f"{file_hash}  {p}")

    # Write in binary mode to guarantee LF-only line endings (sha256sum -c compat).
    out.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return out


def verify_manifest(manifest: str | Path) -> dict[str, bool]:
    """Recompute hashes for every entry in a manifest and compare.

    Args:
        manifest: Path to a sha256sum-format manifest file.

    Returns:
        Dict mapping each file path to ``True`` (hash matches) or ``False``
        (missing or hash mismatch).
    """
    manifest = Path(manifest)
    results: dict[str, bool] = {}

    # Read as bytes, decode, and normalize line endings for portability.
    raw = manifest.read_bytes().decode("utf-8").replace("\r\n", "\n")
    for line in raw.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        # Format: "<sha256>  <path>" (two spaces)
        expected_hash, file_path = line.split("  ", 1)
        try:
            actual = sha256_file(file_path)
            results[file_path] = actual == expected_hash
        except FileNotFoundError:
            results[file_path] = False

    return results

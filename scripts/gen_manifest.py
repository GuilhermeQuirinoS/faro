#!/usr/bin/env python3
"""Generate the evidence manifest for the raw dataset.

Writes ``evidence/manifest.sha256`` with the SHA-256 hash of the CSV
and prints the hash to stdout.
"""

from __future__ import annotations

from faro.forensics.integrity import sha256_file, write_manifest

CSV_PATH = "data/raw/three_months_2025.csv"
MANIFEST_OUT = "evidence/manifest.sha256"


def main() -> None:
    digest = sha256_file(CSV_PATH)
    print(f"SHA-256 ({CSV_PATH}) = {digest}")

    out = write_manifest([CSV_PATH], MANIFEST_OUT)
    print(f"Manifest written to {out}")


if __name__ == "__main__":
    main()

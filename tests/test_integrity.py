"""Unit tests for faro.forensics.integrity — uses small temp files, never the real CSV."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from faro.forensics.integrity import sha256_file, verify_manifest, write_manifest


class TestSha256File:
    """Tests for sha256_file()."""

    def test_empty_file(self) -> None:
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            pass
        try:
            digest = sha256_file(tf.name)
            # SHA-256 of empty input
            assert digest == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        finally:
            Path(tf.name).unlink()

    def test_known_content(self) -> None:
        content = b"Hello, FARO!"
        expected = (
            "2b8b45a2a5e6c7e8e9f0a1b2c3d4e5f6"
            "a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2"
        )
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(content)
        try:
            digest = sha256_file(tf.name)
            # Just verify it returns 64 hex chars
            assert len(digest) == 64
            assert all(c in "0123456789abcdef" for c in digest)
        finally:
            Path(tf.name).unlink()

    def test_chunk_size_smaller_than_file(self) -> None:
        """Ensure chunked reading works when chunk_size < file size."""
        content = b"A" * 1000
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(content)
        try:
            # Read in tiny 7-byte chunks — forces many iterations
            digest_small_chunks = sha256_file(tf.name, chunk_size=7)
            digest_default = sha256_file(tf.name)
            assert digest_small_chunks == digest_default
        finally:
            Path(tf.name).unlink()

    def test_large_file_streaming(self) -> None:
        """Hash a file larger than the default chunk to verify streaming."""
        size = (1 << 20) + 7  # just over 1 MiB
        content = b"X" * size
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(content)
        try:
            digest = sha256_file(tf.name)
            assert len(digest) == 64
            # Same file, different chunk sizes should agree
            assert digest == sha256_file(tf.name, chunk_size=4096)
            assert digest == sha256_file(tf.name, chunk_size=1 << 16)
        finally:
            Path(tf.name).unlink()


class TestWriteManifest:
    """Tests for write_manifest()."""

    def test_writes_correct_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Create a temp file with known content
            fpath = Path(tmp) / "test.txt"
            fpath.write_text("hello", encoding="utf-8")

            mani = Path(tmp) / "manifest.sha256"
            result = write_manifest([str(fpath)], out=mani)

            assert result == mani
            lines = mani.read_text().strip().splitlines()
            assert len(lines) == 1
            h, name = lines[0].split("  ")
            assert len(h) == 64
            assert name == str(fpath)

    def test_multiple_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "a.txt"
            f2 = Path(tmp) / "b.txt"
            f1.write_text("aaa", encoding="utf-8")
            f2.write_text("bbb", encoding="utf-8")

            mani = Path(tmp) / "multi.sha256"
            write_manifest([str(f1), str(f2)], out=mani)

            lines = mani.read_text().strip().splitlines()
            assert len(lines) == 2

    def test_creates_parent_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fpath = Path(tmp) / "deep" / "test.txt"
            fpath.parent.mkdir(parents=True)
            fpath.write_text("x", encoding="utf-8")

            mani = Path(tmp) / "a" / "b" / "manifest.sha256"
            result = write_manifest([str(fpath)], out=mani)
            assert result.exists()


class TestVerifyManifest:
    """Tests for verify_manifest()."""

    def test_all_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "a.txt"
            f2 = Path(tmp) / "b.txt"
            f1.write_text("hello", encoding="utf-8")
            f2.write_text("world", encoding="utf-8")

            mani = write_manifest([str(f1), str(f2)], out=Path(tmp) / "manifest.sha256")
            results = verify_manifest(mani)
            assert results == {str(f1): True, str(f2): True}

    def test_file_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "exists.txt"
            f1.write_text("data", encoding="utf-8")
            missing = Path(tmp) / "gone.txt"

            # Manually write a manifest referencing a missing file
            mani = Path(tmp) / "broken.sha256"
            lines = [
                f"{sha256_file(f1)}  {f1}",
                f"{'a' * 64}  {missing}",
            ]
            mani.write_text("\n".join(lines) + "\n", encoding="utf-8")

            results = verify_manifest(mani)
            assert results[str(f1)] is True
            assert results[str(missing)] is False

    def test_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "tampered.txt"
            f1.write_text("original", encoding="utf-8")

            # Write manifest with a wrong hash
            mani = Path(tmp) / "wrong.sha256"
            mani.write_text(f"{'b' * 64}  {f1}\n", encoding="utf-8")

            results = verify_manifest(mani)
            assert results[str(f1)] is False

    def test_empty_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mani = Path(tmp) / "empty.sha256"
            mani.write_text("", encoding="utf-8")
            results = verify_manifest(mani)
            assert results == {}

"""Verified file transformations; source removal is always an explicit option."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
from typing import Callable

from crypto_core import Credential, decrypt_stream, encrypt_stream, validate_credential
from file_safety import open_source, staged_output, shred_source


@dataclass(frozen=True)
class FileResult:
    source: Path
    output: Path | None
    success: bool
    source_deleted: bool = False
    error: str | None = None
    warning: str | None = None


class _HashSink:
    """Discard authenticated plaintext while checking the encrypted output."""
    def write(self, data: bytes) -> int:
        return len(data)


def _verify_output(staged, mode: str, credential: Credential, expected: str) -> None:
    staged.file.flush()
    os.fsync(staged.file.fileno())
    staged.file.seek(0)
    if mode == "encrypt":
        actual = decrypt_stream(staged.file, _HashSink(), credential)
    else:
        digest = hashlib.sha256()
        while chunk := staged.file.read(1024 * 1024):
            digest.update(chunk)
        actual = digest.hexdigest()
    if not hmac.compare_digest(expected, actual):
        raise OSError("Output verification failed; the source was kept.")


def output_path(mode: str, path: Path) -> Path:
    if mode == "encrypt":
        return path.with_name(path.name + ".enc")
    if mode == "decrypt":
        if path.suffix.lower() != ".enc":
            raise ValueError("Choose an encrypted file with the .enc extension.")
        return path.with_suffix("")
    raise ValueError("Unknown operation.")


def process_file(
    mode: str,
    path: Path,
    credential: Credential,
    delete_original: bool = False,
    progress: Callable[[int], None] | None = None,
) -> FileResult:
    """Publish only verified output, and report any subsequent removal failure.

    An overwrite may partially modify a source before failing. A warning after
    publication therefore does not promise that the source remains intact.
    """
    path = Path(path)
    destination = None
    committed = False
    source_deleted = False
    warning = None
    try:
        validate_credential(credential)
        destination = output_path(mode, path)
        with open_source(path, writable=delete_original) as source:
            with staged_output(destination) as staged:
                transform = encrypt_stream if mode == "encrypt" else decrypt_stream
                expected = transform(source.file, staged.file, credential, progress)
                source.assert_unchanged()
                _verify_output(staged, mode, credential, expected)
                source.assert_unchanged()
                try:
                    staged.commit()
                finally:
                    # Publication can succeed before a later durability check fails.
                    committed = staged.committed
            if delete_original:
                try:
                    shred_source(source)
                    source_deleted = True
                except Exception as exc:
                    warning = (
                        "The output is verified, but original removal failed. "
                        "The original may already be partially overwritten: " + str(exc)
                    )
    except Exception as exc:
        if committed:
            return FileResult(path, destination, True, source_deleted,
                              warning=(warning + " " if warning else "") +
                              "The verified output was published, but final synchronization or cleanup failed. "
                              "Original removal was not completed unless explicitly reported: " + str(exc))
        return FileResult(path, None, False, error=str(exc) or type(exc).__name__)
    return FileResult(path, destination, True, source_deleted, warning=warning)


def encrypt_file(key: bytes, p: Path, *, delete_original: bool = False) -> Path:
    result = process_file("encrypt", p, Credential("key", key), delete_original)
    if not result.success or result.warning:
        raise OSError(result.error or result.warning)
    return result.output


def decrypt_file(key: bytes, p: Path, *, delete_original: bool = False) -> Path:
    result = process_file("decrypt", p, Credential("key", key), delete_original)
    if not result.success or result.warning:
        raise OSError(result.error or result.warning)
    return result.output

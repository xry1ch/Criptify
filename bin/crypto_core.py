"""Authenticated file encryption without filesystem operations.

Criptify v1 uses libsodium secretstream (XChaCha20-Poly1305). A fixed 64-byte
header is authenticated as additional data on every frame. Frames contain a
four-byte big-endian ciphertext length followed by at most 1 MiB + 17 bytes.
The final authenticated tag and the end of the input are both required.

Callers must write into a private temporary file, and publish it only after
this module returns successfully. A later corrupt frame or an I/O failure can
leave authenticated, but incomplete, data in the destination. Streams remain
open; this module never creates, replaces or deletes a file.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import struct
from dataclasses import dataclass, field
from typing import BinaryIO, Callable

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from nacl import bindings
from nacl.exceptions import CryptoError as NaClCryptoError


MAGIC = b"CRIPTIFY"
FORMAT_VERSION = 1
CHUNK_SIZE = 1024 * 1024
LEGACY_MAX_BYTES = 64 * 1024 * 1024  # Limit applies to the encoded Fernet token.
MAX_PASSWORD_BYTES = 1024 * 1024

MODE_KEY = 0
MODE_PASSWORD = 1
KDF_RAW = 0
KDF_ARGON2ID = 1
ARGON2_MEMORY_KIB = 64 * 1024
ARGON2_ITERATIONS = 3
ARGON2_LANES = 4

# magic, version, mode, KDF, reserved, memory KiB, iterations, lanes, salt,
# libsodium's 24-byte stream header. Password KDF parameters are fixed for v1.
HEADER_STRUCT = struct.Struct(">8sBBBBIII16s24s")
HEADER_SIZE = HEADER_STRUCT.size
FRAME_LENGTH_STRUCT = struct.Struct(">I")
MAX_FRAME_SIZE = CHUNK_SIZE + bindings.crypto_secretstream_xchacha20poly1305_ABYTES
AUTHENTICATION_MESSAGE = "The credential is incorrect or the encrypted data is damaged."


class AuthenticationError(ValueError):
    """Incorrect credentials, invalid authentication, or an incomplete stream."""


class FormatError(ValueError):
    """Unsupported format or data outside this version's resource limits."""


@dataclass(frozen=True)
class Credential:
    mode: str  # "key" or "password"
    value: bytes = field(repr=False)  # Base64 key, or the encoded password.


def generate_key() -> bytes:
    """Generate the same base64-encoded 32-byte keys as legacy Criptify."""
    return Fernet.generate_key()


def _decode_key(value: bytes) -> bytes:
    if len(value) != 44:
        raise ValueError("Enter a valid Fernet key.")
    try:
        key = base64.b64decode(value, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Enter a valid Fernet key.") from exc
    if len(key) != bindings.crypto_secretstream_xchacha20poly1305_KEYBYTES:
        raise ValueError("Enter a valid Fernet key.")
    return key


def validate_credential(credential: Credential) -> None:
    """Validate credential syntax without verifying it against a file."""
    if not isinstance(credential, Credential) or not isinstance(credential.value, bytes):
        raise ValueError("Credentials must contain bytes.")
    if credential.mode == "key":
        _decode_key(credential.value)
    elif credential.mode == "password":
        if not credential.value:
            raise ValueError("The password cannot be empty.")
        if len(credential.value) > MAX_PASSWORD_BYTES:
            raise ValueError("The password is too long.")
    else:
        raise ValueError("Unknown credential mode.")


def _derive_password_key(password: bytes, salt: bytes) -> bytes:
    return Argon2id(
        salt=salt,
        length=bindings.crypto_secretstream_xchacha20poly1305_KEYBYTES,
        iterations=ARGON2_ITERATIONS,
        lanes=ARGON2_LANES,
        memory_cost=ARGON2_MEMORY_KIB,
    ).derive(password)


def _read_up_to(source: BinaryIO, size: int) -> bytes:
    """Handle short reads while keeping every requested allocation bounded."""
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        data = source.read(remaining)
        if data is None:
            raise OSError("The input stream would block.")
        if not isinstance(data, bytes):
            raise TypeError("The input must be a binary stream.")
        if len(data) > remaining:
            raise OSError("The input stream returned more bytes than requested.")
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _read_exact(source: BinaryIO, size: int) -> bytes:
    data = _read_up_to(source, size)
    if len(data) != size:
        raise AuthenticationError(AUTHENTICATION_MESSAGE)
    return data


def _write_all(destination: BinaryIO, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = destination.write(view)
        if written is None or written <= 0 or written > len(view):
            raise OSError("The output stream could not complete the write.")
        view = view[written:]


def _notify(progress: Callable[[int], None] | None, total: int) -> None:
    if progress is not None:
        progress(total)


def _parse_header(header: bytes) -> tuple[int, bytes, bytes]:
    if len(header) != HEADER_SIZE:
        raise AuthenticationError(AUTHENTICATION_MESSAGE)
    magic, version, mode, kdf, reserved, memory, iterations, lanes, salt, stream_header = (
        HEADER_STRUCT.unpack(header)
    )
    if magic != MAGIC or version != FORMAT_VERSION:
        raise FormatError("Unsupported Criptify format version.")
    if reserved != 0:
        raise FormatError("Unsupported Criptify header flags.")
    if mode == MODE_KEY:
        if kdf != KDF_RAW or (memory, iterations, lanes) != (0, 0, 0) or salt != bytes(16):
            raise FormatError("Invalid key-mode header.")
    elif mode == MODE_PASSWORD:
        # Reject malicious KDF costs before any Argon2 allocation or computation.
        if kdf != KDF_ARGON2ID or (memory, iterations, lanes) != (
            ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_LANES
        ):
            raise FormatError("Unsupported or unsafe password KDF parameters.")
    else:
        raise FormatError("Unsupported Criptify credential mode.")
    return mode, salt, stream_header


def detect_format(source: BinaryIO) -> str:
    """Inspect only the header and preserve the seekable stream's position.

    A ``fernet`` result identifies a legacy candidate, not a verified token.
    Only decrypt_stream authenticates either format.
    """
    position = source.tell()
    try:
        prefix = _read_up_to(source, len(MAGIC))
        if prefix == MAGIC:
            header = prefix + _read_exact(source, HEADER_SIZE - len(MAGIC))
            mode, _, _ = _parse_header(header)
            return "stream-key" if mode == MODE_KEY else "stream-password"
        try:
            decoded_prefix = base64.b64decode(prefix, altchars=b"-_", validate=True)
        except (binascii.Error, ValueError):
            decoded_prefix = b""
        if len(prefix) == len(MAGIC) and decoded_prefix[:1] == b"\x80":
            return "fernet"
        raise FormatError("Input is not a recognized encrypted file.")
    finally:
        source.seek(position)


def encrypt_stream(
    source: BinaryIO,
    destination: BinaryIO,
    credential: Credential,
    progress: Callable[[int], None] | None = None,
) -> str:
    """Encrypt from the current position; return SHA-256 of the plaintext.

    Progress reports total plaintext input bytes authenticated and written.
    At most two plaintext chunks are buffered to identify the final frame.
    """
    validate_credential(credential)
    if credential.mode == "key":
        mode, kdf = MODE_KEY, KDF_RAW
        memory, iterations, lanes, salt = 0, 0, 0, bytes(16)
        key = _decode_key(credential.value)
    else:
        mode, kdf = MODE_PASSWORD, KDF_ARGON2ID
        memory, iterations, lanes = ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_LANES
        salt = os.urandom(16)
        key = _derive_password_key(credential.value, salt)

    state = bindings.crypto_secretstream_xchacha20poly1305_state()
    stream_header = bindings.crypto_secretstream_xchacha20poly1305_init_push(state, key)
    header = HEADER_STRUCT.pack(
        MAGIC, FORMAT_VERSION, mode, kdf, 0, memory, iterations, lanes, salt, stream_header
    )
    _write_all(destination, header)
    digest = hashlib.sha256()
    processed = 0
    chunk = _read_up_to(source, CHUNK_SIZE)
    while True:
        following = _read_up_to(source, CHUNK_SIZE) if len(chunk) == CHUNK_SIZE else b""
        final = not following
        tag = (
            bindings.crypto_secretstream_xchacha20poly1305_TAG_FINAL
            if final else bindings.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE
        )
        ciphertext = bindings.crypto_secretstream_xchacha20poly1305_push(
            state, chunk, ad=header, tag=tag
        )
        _write_all(destination, FRAME_LENGTH_STRUCT.pack(len(ciphertext)))
        _write_all(destination, ciphertext)
        digest.update(chunk)
        processed += len(chunk)
        _notify(progress, processed)
        if final:
            return digest.hexdigest()
        chunk = following


def _decrypt_legacy(
    source: BinaryIO,
    destination: BinaryIO,
    prefix: bytes,
    credential: Credential,
    progress: Callable[[int], None] | None,
) -> str:
    if credential.mode != "key":
        raise AuthenticationError(AUTHENTICATION_MESSAGE)
    token = prefix + _read_up_to(source, LEGACY_MAX_BYTES + 1 - len(prefix))
    if len(token) > LEGACY_MAX_BYTES:
        raise FormatError("Legacy Fernet tokens are limited to 64 MiB; use the new streaming format.")
    _notify(progress, len(token))
    try:
        plaintext = Fernet(credential.value).decrypt(token)
    except InvalidToken as exc:
        raise AuthenticationError(AUTHENTICATION_MESSAGE) from exc
    # Legacy Fernet authenticates the entire token before any plaintext write.
    _write_all(destination, plaintext)
    return hashlib.sha256(plaintext).hexdigest()


def decrypt_stream(
    source: BinaryIO,
    destination: BinaryIO,
    credential: Credential,
    progress: Callable[[int], None] | None = None,
) -> str:
    """Decrypt v1 or bounded legacy Fernet; return SHA-256 of the plaintext.

    Progress reports total ciphertext input bytes processed, including framing.
    A successful return requires a FINAL tag and no bytes after that frame.
    """
    validate_credential(credential)
    prefix = _read_up_to(source, len(MAGIC))
    if prefix != MAGIC:
        return _decrypt_legacy(source, destination, prefix, credential, progress)

    header = prefix + _read_exact(source, HEADER_SIZE - len(MAGIC))
    mode, salt, stream_header = _parse_header(header)
    expected_mode = MODE_KEY if credential.mode == "key" else MODE_PASSWORD
    if mode != expected_mode:
        raise AuthenticationError(AUTHENTICATION_MESSAGE)
    key = (
        _decode_key(credential.value)
        if mode == MODE_KEY else _derive_password_key(credential.value, salt)
    )
    state = bindings.crypto_secretstream_xchacha20poly1305_state()
    try:
        bindings.crypto_secretstream_xchacha20poly1305_init_pull(state, stream_header, key)
    except (NaClCryptoError, ValueError, RuntimeError) as exc:
        raise AuthenticationError(AUTHENTICATION_MESSAGE) from exc

    digest = hashlib.sha256()
    processed = HEADER_SIZE
    _notify(progress, processed)
    while True:
        frame_size = FRAME_LENGTH_STRUCT.unpack(_read_exact(source, FRAME_LENGTH_STRUCT.size))[0]
        if frame_size < bindings.crypto_secretstream_xchacha20poly1305_ABYTES:
            raise AuthenticationError(AUTHENTICATION_MESSAGE)
        if frame_size > MAX_FRAME_SIZE:
            raise FormatError("Encrypted frame exceeds the 1 MiB resource limit.")
        ciphertext = _read_exact(source, frame_size)
        try:
            plaintext, tag = bindings.crypto_secretstream_xchacha20poly1305_pull(
                state, ciphertext, ad=header
            )
        except (NaClCryptoError, ValueError, RuntimeError) as exc:
            raise AuthenticationError(AUTHENTICATION_MESSAGE) from exc
        if tag not in (
            bindings.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
            bindings.crypto_secretstream_xchacha20poly1305_TAG_FINAL,
        ):
            raise FormatError("Unsupported encrypted frame tag.")
        final = tag == bindings.crypto_secretstream_xchacha20poly1305_TAG_FINAL
        if final and _read_up_to(source, 1):
            raise AuthenticationError(AUTHENTICATION_MESSAGE)
        _write_all(destination, plaintext)
        digest.update(plaintext)
        processed += FRAME_LENGTH_STRUCT.size + frame_size
        _notify(progress, processed)
        if final:
            return digest.hexdigest()

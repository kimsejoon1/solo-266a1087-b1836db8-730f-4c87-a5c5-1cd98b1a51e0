"""AES-GCM encryption for segments at rest and for in-flight upload spools.

Two file formats share this module:

* **Segment files** (committed footage) are a single AES-GCM message:
  ``SEGMENT_MAGIC | nonce(12) | ciphertext | tag(16)``.  The segment number
  is bound as additional authenticated data, so a ciphertext cannot be
  replayed under a different number.

* **Spool files** (uploads still being received) must never hold plaintext
  on disk either.  Each spool is encrypted with an ephemeral key that lives
  only in the service's memory; the body is a sequence of independently
  authenticated records ``len(4) | nonce(12) | ciphertext | tag(16)`` so the
  recorder can stream chunks of any size.  When an upload commits, the spool
  is decrypted with the ephemeral key and re-encrypted with the *currently
  active* key — a key rotation never has to wait for uploads in progress.

Keys are named and loaded from a local JSON file::

    {"keys": {"main": "<base64 of 32 bytes>", ...}}
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import threading
from pathlib import Path
from typing import Iterator, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_LEN = 32  # AES-256
NONCE_LEN = 12
TAG_LEN = 16

SEGMENT_MAGIC = b"RSE1"
SPOOL_MAGIC = b"RSS1"
SEGMENT_OVERHEAD = len(SEGMENT_MAGIC) + NONCE_LEN + TAG_LEN

#: Plaintext bytes per spool record; bounds record sizes and allocations.
MAX_RECORD = 1 << 20

_KEY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class KeyFileError(Exception):
    """The key file is unreadable, malformed, or changed a known key."""


class SegmentDecryptError(Exception):
    """A stored or spooled ciphertext failed format or integrity checks."""


def load_key_file(path: Path) -> dict[str, bytes]:
    """Parse and validate a key file, returning ``{name: raw key}``."""
    path = Path(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise KeyFileError(f"cannot read key file {path}: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise KeyFileError(f"key file {path} is not valid JSON: {exc}") from exc
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, dict) or not keys:
        raise KeyFileError(
            f"key file {path} must contain a non-empty object under \"keys\""
        )
    out: dict[str, bytes] = {}
    for name, value in keys.items():
        if not isinstance(name, str) or not _KEY_NAME.match(name):
            raise KeyFileError(
                f"invalid key name {name!r} in {path}: 1-64 chars of"
                " [A-Za-z0-9._-], starting with a letter or digit"
            )
        if not isinstance(value, str):
            raise KeyFileError(f"key {name!r} in {path} must be a base64 string")
        try:
            raw_key = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise KeyFileError(
                f"key {name!r} in {path} is not valid base64"
            ) from None
        if len(raw_key) != KEY_LEN:
            raise KeyFileError(
                f"key {name!r} in {path} must decode to {KEY_LEN} bytes,"
                f" got {len(raw_key)}"
            )
        out[name] = raw_key
    return out


class KeyRing:
    """Named AES-256 keys held in memory, loaded from a local file.

    ``reload()`` merges keys added to the file (so an operator can publish a
    new key and then rotate to it without a restart).  A key already loaded
    under a name must never change value — that would make every segment it
    protects undecryptable — so a changed value is rejected instead.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._keys = load_key_file(self.path)

    def reload(self) -> None:
        loaded = load_key_file(self.path)
        with self._lock:
            for name, value in loaded.items():
                existing = self._keys.get(name)
                if existing is not None and existing != value:
                    raise KeyFileError(
                        f"key {name!r} in {self.path} changed its value; key"
                        " material already in use must never be replaced"
                    )
            self._keys.update(loaded)

    def get(self, name: Optional[str]) -> Optional[bytes]:
        if name is None:
            return None
        with self._lock:
            return self._keys.get(name)

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._keys)


# ------------------------------------------------------------------ segments


def _segment_aad(number: int) -> bytes:
    return SEGMENT_MAGIC + b":" + str(number).encode("ascii")


def segment_file_size(plain_size: int) -> int:
    """On-disk size of an encrypted segment holding ``plain_size`` bytes."""
    return plain_size + SEGMENT_OVERHEAD


def encrypt_segment_file(
    key: bytes, number: int, plaintext: bytes, out_path: Path
) -> None:
    """Write ``plaintext`` as one authenticated segment file and fsync it."""
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _segment_aad(number))
    with open(out_path, "wb") as handle:
        handle.write(SEGMENT_MAGIC)
        handle.write(nonce)
        handle.write(ciphertext)
        handle.flush()
        os.fsync(handle.fileno())


def decrypt_segment_file(key: bytes, number: int, path: Path) -> bytes:
    """Read and authenticate a segment file, returning its plaintext."""
    try:
        with open(path, "rb") as handle:
            blob = handle.read()
    except OSError as exc:
        raise SegmentDecryptError(f"cannot read segment file {path}: {exc}") from exc
    if len(blob) < SEGMENT_OVERHEAD or not blob.startswith(SEGMENT_MAGIC):
        raise SegmentDecryptError(f"segment file {path} has an unknown format")
    nonce = blob[len(SEGMENT_MAGIC) : len(SEGMENT_MAGIC) + NONCE_LEN]
    ciphertext = blob[len(SEGMENT_MAGIC) + NONCE_LEN :]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, _segment_aad(number))
    except InvalidTag:
        raise SegmentDecryptError(
            f"segment file {path} failed its integrity check"
        ) from None


# --------------------------------------------------------------------- spool


class SpoolWriter:
    """Streams one in-flight upload to ``tmp/``, never as plaintext.

    With ``encrypt=True`` the body is sealed record by record under an
    ephemeral key kept only in memory; ``iter_plaintext`` is the only way
    back and is used at commit time to re-encrypt under the active key.
    With ``encrypt=False`` (encryption not configured) it is a plain file
    writer, preserving the original on-disk behaviour.
    """

    def __init__(self, path: Path, encrypt: bool) -> None:
        self.path = Path(path)
        self._encrypt = encrypt
        self._key = os.urandom(KEY_LEN) if encrypt else None
        self._aes = AESGCM(self._key) if encrypt else None
        self._handle = open(self.path, "wb")
        self._index = 0
        self._closed = False
        if encrypt:
            self._handle.write(SPOOL_MAGIC)

    @staticmethod
    def _record_aad(index: int) -> bytes:
        return SPOOL_MAGIC + index.to_bytes(8, "big")

    def write(self, chunk: bytes) -> None:
        if self._closed:
            raise ValueError("spool is already closed")
        if not self._encrypt:
            self._handle.write(chunk)
            return
        view = memoryview(chunk)
        while len(view) > 0:
            piece = bytes(view[:MAX_RECORD])
            view = view[MAX_RECORD:]
            nonce = os.urandom(NONCE_LEN)
            ciphertext = self._aes.encrypt(
                nonce, piece, self._record_aad(self._index)
            )
            self._handle.write(len(piece).to_bytes(4, "big"))
            self._handle.write(nonce)
            self._handle.write(ciphertext)
            self._index += 1

    def close(self) -> None:
        if not self._closed:
            self._handle.flush()
            os.fsync(self._handle.fileno())
            self._handle.close()
            self._closed = True

    def iter_plaintext(self) -> Iterator[bytes]:
        """Yield the spooled body, verifying every record if encrypted."""
        if not self._closed:
            raise ValueError("spool must be closed before it is read back")
        with open(self.path, "rb") as handle:
            if not self._encrypt:
                while True:
                    chunk = handle.read(MAX_RECORD)
                    if not chunk:
                        return
                    yield chunk
            if handle.read(len(SPOOL_MAGIC)) != SPOOL_MAGIC:
                raise SegmentDecryptError(
                    f"spool {self.path} is missing its magic header"
                )
            index = 0
            while True:
                header = handle.read(4)
                if not header:
                    return
                if len(header) != 4:
                    raise SegmentDecryptError(
                        f"spool {self.path} has a truncated record header"
                    )
                plain_len = int.from_bytes(header, "big")
                if plain_len > MAX_RECORD:
                    raise SegmentDecryptError(
                        f"spool {self.path} record length {plain_len} is out"
                        " of bounds"
                    )
                nonce = handle.read(NONCE_LEN)
                ciphertext = handle.read(plain_len + TAG_LEN)
                if len(nonce) != NONCE_LEN or len(ciphertext) != plain_len + TAG_LEN:
                    raise SegmentDecryptError(
                        f"spool {self.path} has a truncated record"
                    )
                try:
                    yield self._aes.decrypt(
                        nonce, ciphertext, self._record_aad(index)
                    )
                except InvalidTag:
                    raise SegmentDecryptError(
                        f"spool {self.path} record {index} failed its"
                        " integrity check"
                    ) from None
                index += 1

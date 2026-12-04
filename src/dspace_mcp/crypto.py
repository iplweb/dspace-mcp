# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Encryption of the DSpace tokens kept in SQLite.

Each grant holds a live DSpace JWT of its user, so a copy of the database would be
a set of working DSpace sessions. The tokens are therefore stored encrypted
(Fernet: AES-128-CBC + HMAC-SHA256) with a key that is not in the database:

- MCP_SECRET_KEY: any string with enough entropy (e.g. ``openssl rand -base64 32``);
  the Fernet key is derived from it with HKDF-SHA256. Keep it outside the data
  volume (secret store, .env not in backups of the volume).
- Unset: a random key is generated once into ``secret.key`` next to the database
  (mode 0600). This protects copies of the database file alone (a leaked
  ``mcp.sqlite3`` or a backup of just that file), not someone who can read the
  whole data volume.

MCP_SECRET_KEY_PREVIOUS (comma-separated) lists old keys: values encrypted with
them can still be read, and the startup migration re-encrypts them with the
current key.
"""

import base64
import logging
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

logger = logging.getLogger(__name__)

PREFIX = "enc:v1:"
KEY_FILE = "secret.key"
_HKDF_INFO = b"dspace-mcp token encryption v1"


class DecryptionError(Exception):
    """A stored value cannot be decrypted with any of the configured keys."""


def derive_key(secret: str) -> bytes:
    """A Fernet key from an arbitrary secret string."""
    if len(secret.strip()) < 16:
        raise ValueError("MCP_SECRET_KEY is too short (use at least 16 characters, e.g. openssl rand -base64 32)")
    raw = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_HKDF_INFO).derive(secret.strip().encode())
    return base64.urlsafe_b64encode(raw)


def derive_secret(secret: str, purpose: str) -> bytes:
    """A 32-byte key for another purpose (e.g. "csrf"), independent of the token key."""
    if len(secret.strip()) < 16:
        raise ValueError("MCP_SECRET_KEY is too short (use at least 16 characters, e.g. openssl rand -base64 32)")
    info = f"dspace-mcp {purpose} v1".encode()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(secret.strip().encode())


def load_key_file(path: str | os.PathLike) -> str:
    """The secret in ``path``, generated (mode 0600) if the file does not exist."""
    p = Path(path)
    try:
        return p.read_text().strip()
    except FileNotFoundError:
        pass  # first start: generate below
    p.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_urlsafe(32)
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return p.read_text().strip()  # created concurrently by another process
    with os.fdopen(fd, "w") as f:
        f.write(value + "\n")
    logger.warning("MCP_SECRET_KEY is not set: generated a token encryption key in %s. "
                   "Set MCP_SECRET_KEY to keep the key outside the data volume.", p)
    return value


class TokenCipher:
    """Encrypts and decrypts stored DSpace tokens."""

    def __init__(self, secret: str, previous: list[str] | tuple[str, ...] = ()):
        keys = [Fernet(derive_key(secret))] + [Fernet(derive_key(s)) for s in previous if s.strip()]
        self._fernet = MultiFernet(keys)
        self._current = keys[0]

    @classmethod
    def ephemeral(cls) -> "TokenCipher":
        """A throwaway key (in-memory databases, tests)."""
        return cls(secrets.token_urlsafe(32))

    @classmethod
    def from_config(cls, secret: str | None, previous: str | None, key_file: str) -> "TokenCipher":
        secret = (secret or "").strip() or load_key_file(key_file)
        old = [s.strip() for s in (previous or "").split(",") if s.strip()]
        return cls(secret, old)

    @staticmethod
    def is_encrypted(value: str | None) -> bool:
        return bool(value) and value.startswith(PREFIX)

    def encrypt(self, value: str) -> str:
        if not value:
            return value  # revoked grants keep an empty token
        return PREFIX + self._current.encrypt(value.encode()).decode()

    def decrypt(self, value: str | None) -> str | None:
        if not value or not value.startswith(PREFIX):
            return value  # empty, or plaintext from before encryption (migrated at startup)
        try:
            return self._fernet.decrypt(value[len(PREFIX):].encode()).decode()
        except InvalidToken:
            raise DecryptionError("stored token cannot be decrypted (was MCP_SECRET_KEY changed?)") from None

    def needs_rewrite(self, value: str | None) -> bool:
        """True for plaintext, or for a value encrypted with one of the previous keys."""
        if not value:
            return False
        if not value.startswith(PREFIX):
            return True
        try:
            self._current.decrypt(value[len(PREFIX):].encode())
        except InvalidToken:
            return True
        return False

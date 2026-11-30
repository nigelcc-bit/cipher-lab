"""Hash-based commit-reveal.

A commitment lets you fix a value now and reveal it later, so that
(1) nobody can learn the value from the commitment (hiding), and
(2) you cannot later claim you committed to something else (binding).

    commitment = SHA256(len(tag) || tag || salt || message)

``len(tag)`` is a fixed-width 2-byte big-endian length, so the boundary
between tag and the rest is unambiguous: tag ``b"ab"`` with data ``b"c..."``
cannot collide with tag ``b"abc"`` with data ``b"..."``. The 32-byte random
salt is what makes the commitment hiding even when the message comes from a
small set of possibilities (see ``tests/test_commit.py``).

Learning code only.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

DEFAULT_TAG = b"cipherlab/commit/v1"
SALT_BYTES = 32
TAG_LEN_BYTES = 2


def _digest(message: bytes, salt: bytes, tag: bytes) -> bytes:
    if len(tag) >= 1 << (8 * TAG_LEN_BYTES):
        raise ValueError("tag too long")
    prefix = len(tag).to_bytes(TAG_LEN_BYTES, "big") + tag
    return hashlib.sha256(prefix + salt + message).digest()


def commit(message: bytes, tag: bytes = DEFAULT_TAG) -> tuple[bytes, bytes]:
    """Commit to ``message``. Returns ``(commitment, salt)``; keep the salt secret until reveal."""
    salt = secrets.token_bytes(SALT_BYTES)
    return _digest(message, salt, tag), salt


def verify(commitment: bytes, salt: bytes, message: bytes, tag: bytes = DEFAULT_TAG) -> bool:
    """Check a revealed ``(salt, message)`` against ``commitment`` in constant time."""
    if len(salt) != SALT_BYTES:
        return False
    return hmac.compare_digest(commitment, _digest(message, salt, tag))

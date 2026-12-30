# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""The text forms of the two values a sealer is given (format section 1)."""

from __future__ import annotations

import base64
import hashlib
import re

PUBLIC_KEY_ENV = "SESSIONIST_SEAL_PUBLIC_KEY"
HASH_SECRET_ENV = "SESSIONIST_SEAL_HASH_SECRET"

PUBLIC_KEY_PREFIX = "sessionist_pk1_"
HASH_SECRET_PREFIX = "sessionist_hs1_"
PRIVATE_KEY_PREFIX = "sessionist_sk1_"

_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")


class KeyFormatError(ValueError):
    """The value is not in the form the format defines. The message never quotes the value."""


def _decode(text: str, prefix: str, what: str) -> bytes:
    text = text.strip()
    if text.startswith(PRIVATE_KEY_PREFIX):
        raise KeyFormatError(f"{what} was given a private key; a sealer takes the public key and never a private one")
    if not text.startswith(prefix):
        raise KeyFormatError(f"{what} must start with {prefix}")
    body = text[len(prefix) :]
    if not _BASE64URL.fullmatch(body) or len(body) % 4 == 1:
        raise KeyFormatError(f"{what} is not base64url without padding after {prefix}")
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    if len(raw) != 32:
        raise KeyFormatError(f"{what} must hold 32 bytes, and this one holds {len(raw)}")
    return raw


def parse_public_key(text: str) -> bytes:
    """The 32 raw bytes of an X25519 public key written ``sessionist_pk1_...``."""
    return _decode(text, PUBLIC_KEY_PREFIX, "the public key")


def parse_hash_secret(text: str) -> bytes:
    """The 32 raw bytes of a hashing secret written ``sessionist_hs1_...``."""
    return _decode(text, HASH_SECRET_PREFIX, "the hashing secret")


def key_id(public_key: bytes) -> str:
    """The first 8 bytes of the SHA-256 of the public key, in lowercase hex."""
    return hashlib.sha256(public_key).digest()[:8].hex()

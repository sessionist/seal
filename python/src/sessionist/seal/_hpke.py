# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""Encryption (format section 4): HPKE, RFC 9180, base mode, single-shot, with
DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM. The work is done by ``cryptography``.

This module seals. Nothing in the package opens what it seals: a sealer never holds a private
key, and the opener the tests use lives with the tests."""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

_SUITE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)

ENC_BYTES = 32
TAG_BYTES = 16


def load_public_key(raw: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(raw)


def seal(public_key: X25519PublicKey, info: bytes, plaintext: bytes) -> bytes:
    """The encapsulated key (32 bytes) followed by the ciphertext, which is the plaintext's
    length plus a 16 byte tag. A new ephemeral key is made on every call."""
    return _SUITE.encrypt(plaintext, public_key, info=info)

# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""The opener the tests use. It is not part of the package: a sealer never holds a private key."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

SUITE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)


def text_form(prefix: str, raw: bytes) -> str:
    return prefix + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def raw_form(prefix: str, text: str) -> bytes:
    assert text.startswith(prefix)
    body = text[len(prefix) :]
    return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


class Keys:
    """A key pair and a hashing secret, in raw bytes and in the format's text forms."""

    def __init__(self, private_raw: bytes | None = None, secret_raw: bytes | None = None) -> None:
        private = X25519PrivateKey.from_private_bytes(private_raw) if private_raw else X25519PrivateKey.generate()
        self.private_raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        self.public_raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.secret_raw = secret_raw if secret_raw is not None else bytes(range(32))
        self.public_key = text_form("sessionist_pk1_", self.public_raw)
        self.private_key = text_form("sessionist_sk1_", self.private_raw)
        self.hash_secret = text_form("sessionist_hs1_", self.secret_raw)


def open_bundle(attributes: Mapping[str, Any], kind: str, trace_id: str, span_id: str, private_raw: bytes) -> dict[str, Any]:
    """Opens what a sealer left on a span or log record. ``attributes`` maps names to plain
    values; the ids are lowercase hex, as they arrived. Raises when the value does not open."""
    sealed = base64.b64decode(attributes["sessionist.sealed"], validate=True)
    info = f"sessionist.sealed/{attributes['sessionist.sealed.v']} {kind} {trace_id} {span_id}".encode("ascii")
    plaintext = SUITE.decrypt(sealed, X25519PrivateKey.from_private_bytes(private_raw), info=info)
    assert len(plaintext) == attributes["sessionist.sealed.bytes"]
    return json.loads(plaintext)

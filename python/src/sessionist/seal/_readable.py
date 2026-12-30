# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""What stays readable (format section 2). The list is data: ``readable.json`` beside this
module is a copy of ``format/readable.json``, and a test fails when the two differ."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
from typing import Any

SEALED = "sessionist.sealed"
SEALED_VERSION = "sessionist.sealed.v"
SEALED_KEY = "sessionist.sealed.key"
SEALED_BYTES = "sessionist.sealed.bytes"
REMOVED = "sessionist.sealed.removed"

# The sealer's own attributes. A span that already carries them passes them through untouched.
OWN_NAMES = frozenset({SEALED, SEALED_VERSION, SEALED_KEY, SEALED_BYTES, REMOVED})

HASH_PREFIX = "h1:"
_HASH_FORM = re.compile(r"h1:[0-9a-f]{64}")


@dataclass(frozen=True)
class ReadableList:
    revision: int
    readable: frozenset[str]
    hashed: frozenset[str]
    string_bytes: int
    array_items: int

    def _scalar_within_limits(self, value: Any) -> bool:
        if isinstance(value, bool):
            return True
        if isinstance(value, str):
            # A string of at most string_bytes characters can still be longer in UTF-8.
            return len(value) <= self.string_bytes and len(value.encode("utf-8", "surrogatepass")) <= self.string_bytes
        return isinstance(value, (int, float))

    def within_limits(self, value: Any) -> bool:
        """True for a number, a boolean, a short string, or a short list of those."""
        if self._scalar_within_limits(value):
            return True
        if isinstance(value, (list, tuple)):
            return len(value) <= self.array_items and all(self._scalar_within_limits(item) for item in value)
        return False

    def decide(self, attributes: Mapping[str, Any] | None, hash_secret: bytes | None) -> tuple[dict[str, Any], bool]:
        """Splits one set of attributes. Returns what stays on the outside, in the original
        order, and whether anything was sealed or hashed."""
        kept: dict[str, Any] = {}
        changed = False
        for name, value in (attributes or {}).items():
            if name in OWN_NAMES:
                kept[name] = value
            elif name in self.hashed:
                if isinstance(value, str) and _HASH_FORM.fullmatch(value):
                    kept[name] = value  # hashed already, by a sealer that ran before this one
                else:
                    changed = True
                    if hash_secret is not None and isinstance(value, str):
                        kept[name] = hash_value(hash_secret, value)
            elif name in self.readable and self.within_limits(value):
                kept[name] = value
            else:
                changed = True
        return kept, changed


def hash_value(secret: bytes, value: str) -> str:
    digest = hmac.new(secret, value.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return HASH_PREFIX + digest


def load() -> ReadableList:
    text = resources.files(__package__).joinpath("readable.json").read_text(encoding="utf-8")
    data = json.loads(text)
    readable: Sequence[str] = data["readable"]
    hashed: Sequence[str] = data["hashed"]
    return ReadableList(
        revision=int(data["revision"]),
        readable=frozenset(readable),
        hashed=frozenset(hashed),
        string_bytes=int(data["limits"]["string_bytes"]),
        array_items=int(data["limits"]["array_items"]),
    )

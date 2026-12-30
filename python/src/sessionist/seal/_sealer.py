# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""Sealing one span or one log record (format section 5)."""

from __future__ import annotations

import base64
import logging
import os
import threading
from typing import Any

from . import _bundle, _hpke, _keys, _readable, _sdk
from ._readable import REMOVED, SEALED, SEALED_BYTES, SEALED_KEY, SEALED_VERSION

logger = logging.getLogger("sessionist.seal")

REMOVED_NO_KEY = "no_key"
REMOVED_ERROR = "error"

_said: set[str] = set()
_said_lock = threading.Lock()


def say_once(level: int, message: str) -> None:
    """One line per distinct message for the life of the process. No message quotes a key or
    anything from a span."""
    with _said_lock:
        if message in _said:
            return
        _said.add(message)
    logger.log(level, message)


class Sealer:
    """Holds the public key, and nothing that could open what it seals."""

    def __init__(self, public_key: bytes | None, hash_secret: bytes | None, readable: _readable.ReadableList | None = None) -> None:
        self._readable = readable if readable is not None else _readable.load()
        self._key = _hpke.load_public_key(public_key) if public_key is not None else None
        self._key_id = _keys.key_id(public_key) if public_key is not None else None
        self._hash_secret = hash_secret

    @property
    def has_key(self) -> bool:
        return self._key is not None

    def _sealed_attributes(self, kept: dict[str, Any], already_sealed: bool, info: bytes, document: Any) -> None:
        """Adds to ``kept`` either the four attributes of a sealed bundle or the one attribute
        that says the content was removed. ``document`` is called only when there is a key."""
        if already_sealed:
            # Sealed once already and given more content since. A span carries one bundle, so
            # what was added is removed.
            kept.setdefault(REMOVED, REMOVED_ERROR)
            return
        if self._key is None:
            kept[REMOVED] = REMOVED_NO_KEY
            return
        try:
            bundle = _bundle.to_bytes(document())
            sealed = _hpke.seal(self._key, info, bundle)
        except Exception:  # noqa: BLE001 - a failure here must cost this span's content, never the agent
            say_once(logging.ERROR, "sessionist.seal could not seal a span or log record; its content was removed and not sent.")
            kept[REMOVED] = REMOVED_ERROR
            return
        kept[SEALED] = base64.b64encode(sealed).decode("ascii")
        kept[SEALED_VERSION] = _bundle.FORMAT_VERSION
        kept[SEALED_KEY] = self._key_id
        kept[SEALED_BYTES] = len(bundle)

    def needs_sealing(self, span: Any) -> bool:
        """True when the span, read as an exporter reads it, carries something this sealer
        would seal or remove."""
        view = _sdk.read_span(span)
        if view.status_message:
            return True
        if self._readable.decide(view.attributes, self._hash_secret)[1]:
            return True
        return any(self._readable.decide(item.attributes, self._hash_secret)[1] for item in (*view.events, *view.links))

    def span(self, span: Any) -> None:
        view = _sdk.read_span(span)
        kept, changed = self._readable.decide(view.attributes, self._hash_secret)
        events: list[dict[str, Any] | None] = []
        for event in view.events:
            event_kept, event_changed = self._readable.decide(event.attributes, self._hash_secret)
            events.append(event_kept if event_changed else None)
            changed = changed or event_changed
        links: list[dict[str, Any] | None] = []
        for link in view.links:
            link_kept, link_changed = self._readable.decide(link.attributes, self._hash_secret)
            links.append(link_kept if link_changed else None)
            changed = changed or link_changed
        has_message = bool(view.status_message)
        if not changed and not has_message:
            return  # nothing to seal: the span is left exactly as it is
        already = SEALED in view.attributes or REMOVED in view.attributes
        info = _bundle.span_info(view.trace_id, view.span_id)
        self._sealed_attributes(kept, already, info, lambda: _bundle.span_document(view))
        _sdk.replace_span(span, kept, has_message, events, links)

    def log(self, log_record: Any) -> None:
        view = _sdk.read_log(log_record)
        kept, changed = self._readable.decide(view.attributes, self._hash_secret)
        if not changed and view.body is None:
            return
        already = SEALED in view.attributes or REMOVED in view.attributes
        info = _bundle.log_info(view.trace_id, view.span_id)
        self._sealed_attributes(kept, already, info, lambda: _bundle.log_document(view))
        _sdk.replace_log(log_record, kept)


def from_settings(public_key: str | None, hash_secret: str | None) -> Sealer:
    """A sealer from the two values, each read from the environment when not given. A missing
    or unusable key never stops the agent: content is then removed and not sent."""
    key_text = public_key if public_key is not None else os.environ.get(_keys.PUBLIC_KEY_ENV)
    secret_text = hash_secret if hash_secret is not None else os.environ.get(_keys.HASH_SECRET_ENV)

    key: bytes | None = None
    if not key_text or not key_text.strip():
        say_once(
            logging.WARNING,
            f"{_keys.PUBLIC_KEY_ENV} is not set. sessionist.seal removes the content of spans and log records and sends none of it.",
        )
    else:
        try:
            key = _keys.parse_public_key(key_text)
        except _keys.KeyFormatError as error:
            say_once(
                logging.WARNING,
                f"{_keys.PUBLIC_KEY_ENV} cannot be used: {error}. "
                "sessionist.seal removes the content of spans and log records and sends none of it.",
            )

    secret: bytes | None = None
    if secret_text and secret_text.strip():
        try:
            secret = _keys.parse_hash_secret(secret_text)
        except _keys.KeyFormatError as error:
            say_once(
                logging.WARNING,
                f"{_keys.HASH_SECRET_ENV} cannot be used: {error}. The conversation id is sealed and no hashed form is sent.",
            )
    return Sealer(key, secret)

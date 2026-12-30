# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""The span processor and the log record processor that seal, and ``install``."""

from __future__ import annotations

import logging
import threading
import weakref
from typing import Any

from opentelemetry import trace as trace_api
from opentelemetry.sdk.trace import SpanProcessor

from . import _sdk, _selftest
from ._readable import REMOVED, SEALED
from ._sealer import REMOVED_ERROR, Sealer, from_settings, say_once

_NOT_CHANGED = (
    f"sessionist.seal could not change a span or log record on opentelemetry-sdk {_sdk.SDK_VERSION}. "
    "Its content may have been exported unsealed."
)
_ADDED_AFTER = (
    "A span processor added after sessionist.seal put content on a span that was already sealed. "
    "A span carries one sealed bundle, so that content was removed and not sent. "
    "Add the sealer after the other span processors and it seals what they add."
)
_NO_HOOK = (
    f"opentelemetry-sdk {_sdk.SDK_VERSION} did not call sessionist.seal while a span was ending, so the span was sealed in on_end. "
    "Span processors that ran before the sealer may have exported its content unsealed. "
    "Add the sealer to the tracer provider itself, not inside a processor that passes on only on_start and on_end."
)

# The methods through which a span takes content while it is ending.
_WRITERS = ("set_attribute", "set_attributes", "add_event", "add_link", "set_status", "record_exception")


class _Ending:
    """The spans a processor sealed while they were ending, by id, until their ``on_end``. The
    span handed to ``on_end`` is another object, so the ids are what the two have in common."""

    _LIMIT = 4096

    def __init__(self) -> None:
        self._ids: dict[tuple[int, int], None] = {}
        self._mutex = threading.Lock()

    def add(self, key: tuple[int, int]) -> None:
        with self._mutex:
            self._ids[key] = None
            if len(self._ids) > self._LIMIT:  # a span whose on_end never came
                del self._ids[next(iter(self._ids))]

    def take(self, key: tuple[int, int]) -> bool:
        with self._mutex:
            return self._ids.pop(key, self) is None


def _guarded(function: Any, span_ref: Any, look_again: Any) -> Any:
    """``function`` as a method of the span behind ``span_ref`` that has the span looked at again
    each time it is used. It holds the span weakly, so a span and its methods form no cycle."""

    def guarded(*args: Any, **kwargs: Any) -> Any:
        span = span_ref()
        if span is None:
            return None
        result = function(span, *args, **kwargs)
        look_again(span)
        return result

    return guarded


class SealingSpanProcessor(SpanProcessor):
    """Seals each span while it is ending, before any processor's ``on_end`` runs, so every
    exporter of the tracer provider sees the sealed form, wherever the sealer was added.

    A processor added after the sealer runs its own ending hook once the span is sealed. What it
    puts on the span there through the span's methods is looked at as it is added: a readable
    attribute stays, and anything else is removed, because a span carries one bundle. Added
    last, the sealer seals what every other processor adds.

    The public key and the hashing secret are read from ``SESSIONIST_SEAL_PUBLIC_KEY`` and
    ``SESSIONIST_SEAL_HASH_SECRET`` unless given here. With no usable key, content is removed
    and not sent, and the agent keeps running.

    Raises :class:`SelfTestError` when constructed on an SDK where content would stay readable.
    """

    def __init__(
        self,
        *,
        public_key: str | None = None,
        hash_secret: str | None = None,
        _sealer: Sealer | None = None,
        _self_test: bool = True,
        _quiet: bool = False,
    ) -> None:
        self._sealer = _sealer if _sealer is not None else from_settings(public_key, hash_secret)
        self._ending = _Ending()
        self._late_logs: Any = None
        # The self-test puts content on a sealed span on purpose. Its processor says nothing of it.
        self._quiet = _quiet
        if _self_test:
            _selftest.ensure()

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        if self._late_logs is not None:
            self._late_logs()

    def _on_ending(self, span: Any) -> None:
        try:
            self._ending.add(_sdk.span_key(span))
        except Exception:  # noqa: BLE001 - nothing raised here may reach the agent
            pass
        self._seal(span)
        self._guard(span)

    def on_end(self, span: Any) -> None:
        try:
            sealed_while_ending = self._ending.take(_sdk.span_key(span))
        except Exception:  # noqa: BLE001
            sealed_while_ending = False
        if not self._needs_sealing(span):
            return
        if not sealed_while_ending:
            # The ending hook never reached this processor. Sealing here still protects every
            # processor that runs after this one, and any that holds the span to export it later.
            say_once(logging.ERROR, _NO_HOOK)
        elif self._carries_bundle(span) and not self._quiet:
            say_once(logging.WARNING, _ADDED_AFTER)
        self._seal(span)

    def _seal(self, span: Any) -> None:
        try:
            self._sealer.span(span)
        except Exception:  # noqa: BLE001 - nothing raised here may reach the agent
            try:
                _sdk.empty_span(span, {REMOVED: REMOVED_ERROR})
            except Exception:  # noqa: BLE001
                say_once(logging.ERROR, _NOT_CHANGED)

    def _needs_sealing(self, span: Any) -> bool:
        try:
            return self._sealer.needs_sealing(span)
        except Exception:  # noqa: BLE001
            return True

    @staticmethod
    def _carries_bundle(span: Any) -> bool:
        attributes = span.attributes or {}
        return SEALED in attributes or REMOVED in attributes

    def _seal_added(self, span: Any) -> None:
        """Seals or removes what was put on the span since this processor last looked at it."""
        if not self._needs_sealing(span):
            return
        # A span that had nothing to seal until now is sealed in full. One that already carries
        # a bundle, or the mark that its content was removed, loses what was added.
        if self._carries_bundle(span) and not self._quiet:
            say_once(logging.WARNING, _ADDED_AFTER)
        self._seal(span)

    def _guard(self, span: Any) -> None:
        """After sealing, has the span's own methods look at the span again each time they are
        used. The ending hooks of the processors added after this one run while the span still
        takes changes, and before any processor's ``on_end``. So whatever they add is sealed or
        removed at once, and no exporter sees it readable, whichever side of the sealer it is on.
        On an SDK where the span no longer takes changes at this point there is nothing to guard."""
        try:
            if not _sdk.still_ending(span):
                return
            span_ref = weakref.ref(span)
            for name in _WRITERS:
                function = getattr(type(span), name, None)
                if callable(function):
                    setattr(span, name, _guarded(function, span_ref, self._seal_added))
        except Exception:  # noqa: BLE001 - on_end looks at the span again
            pass

    def shutdown(self) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


class SealingLogRecordProcessor(_sdk.logs_sdk.LogRecordProcessor):  # type: ignore[misc,name-defined]
    """Seals each log record as it is emitted.

    Log record processors run in the order they were added, and one that exports does so as soon
    as it is called, so this processor must run first. :func:`install` puts it first. Added by
    hand, it must be added before every other log record processor.
    """

    def __init__(self, *, public_key: str | None = None, hash_secret: str | None = None, _sealer: Sealer | None = None, _self_test: bool = True) -> None:
        self._sealer = _sealer if _sealer is not None else from_settings(public_key, hash_secret)
        if _self_test:
            _selftest.ensure()

    def on_emit(self, log_record: Any) -> None:
        try:
            self._sealer.log(log_record)
        except Exception:  # noqa: BLE001 - nothing raised here may reach the agent
            try:
                _sdk.replace_log(log_record, {REMOVED: REMOVED_ERROR})
            except Exception:  # noqa: BLE001
                say_once(logging.ERROR, _NOT_CHANGED)

    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


_installed: "weakref.WeakSet[Any]" = weakref.WeakSet()
_installed_lock = threading.Lock()

_NO_LOGGER_PROVIDER = (
    "sessionist.seal is sealing spans. No SDK logger provider was found, so log records are not sealed. "
    "If the application sets one up after this, its log records leave unsealed until the sealer finds it: "
    "call install() after both providers are set up."
)
_LATE_LOGGER_PROVIDER = (
    "An SDK logger provider was set up after sessionist.seal.install(). Its log records are sealed from now on; "
    "any that were emitted before this were not. Call install() after both providers are set up."
)
_LATE_LOGGER_PROVIDER_FAILED = (
    "sessionist.seal could not seal a logger provider that was set up after install(). "
    "Its log records leave unsealed. Call install() after both providers are set up."
)


def _seal_logs(logger_provider: Any, sealer: Sealer) -> None:
    with _installed_lock:
        if logger_provider in _installed:
            return
        _sdk.place_first(logger_provider, SealingLogRecordProcessor(_sealer=sealer, _self_test=False))
        _installed.add(logger_provider)


def _watch_for_logger_provider(processor: SealingSpanProcessor, sealer: Sealer) -> Any:
    """What the span processor calls at each span's start until the application has an SDK
    logger provider: when one has become the global provider, its log records are sealed from
    then on. It narrows the time a late provider goes unsealed; it cannot close it, which is why
    ``install`` is to be called after both providers are set up."""

    def look() -> None:
        try:
            logger_provider = _sdk.logs_api.get_logger_provider()
            if not hasattr(logger_provider, "add_log_record_processor"):
                return
            processor._late_logs = None
            _seal_logs(logger_provider, sealer)
            say_once(logging.WARNING, _LATE_LOGGER_PROVIDER)
        except Exception:  # noqa: BLE001 - nothing raised here may reach the agent
            processor._late_logs = None
            say_once(logging.ERROR, _LATE_LOGGER_PROVIDER_FAILED)

    return look


def install(tracer_provider: Any = None, logger_provider: Any = None, *, public_key: str | None = None, hash_secret: str | None = None) -> None:
    """Seals everything the given providers export. Call it once, after both providers are set up.

    ``tracer_provider`` and ``logger_provider`` default to the global ones. A tracer provider is
    required. Log records are sealed when the application has an SDK logger provider, and the
    sealer is put ahead of the log record processors already there.

    With no SDK logger provider yet, a warning says that log records are not sealed. If one
    becomes the global provider later, the sealer finds it at the next span and seals its log
    records from then on; what it emitted before that went out unsealed.

    Raises ``RuntimeError`` when there is no SDK tracer provider to seal, and
    :class:`SelfTestError` on an SDK where content would stay readable. Both are raised here, at
    startup, and never while the agent is running.
    """
    tracer_provider = tracer_provider if tracer_provider is not None else trace_api.get_tracer_provider()
    if not hasattr(tracer_provider, "add_span_processor"):
        raise RuntimeError(
            "sessionist.seal.install() found no OpenTelemetry SDK tracer provider. "
            "Set the tracer provider up first, or pass it: install(tracer_provider=...)."
        )
    watches_global = logger_provider is None
    logger_provider = logger_provider if logger_provider is not None else _sdk.logs_api.get_logger_provider()
    seals_logs = hasattr(logger_provider, "add_log_record_processor")

    sealer = from_settings(public_key, hash_secret)
    _selftest.ensure()

    span_processor: SealingSpanProcessor | None = None
    with _installed_lock:
        if tracer_provider not in _installed:
            span_processor = SealingSpanProcessor(_sealer=sealer, _self_test=False)
            tracer_provider.add_span_processor(span_processor)
            _installed.add(tracer_provider)
    if seals_logs:
        _seal_logs(logger_provider, sealer)
    else:
        say_once(logging.WARNING, _NO_LOGGER_PROVIDER)
        if span_processor is not None and watches_global:
            span_processor._late_logs = _watch_for_logger_provider(span_processor, sealer)

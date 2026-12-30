# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""The self-test a sealer runs once, when the first one is made.

It sends one span and one log record of known content through the sealer on providers of its
own, with an exporting processor registered ahead of the sealer, and checks that nothing of that
content is readable in what the exporter was handed. It is the guard for the private names in
``_sdk``: on an SDK version where one of them no longer does its work, the sealer refuses to
start. It is the one case in which a sealer stops the agent."""

from __future__ import annotations

import contextlib
import logging
import os
import threading
from typing import Any

from opentelemetry.context import Context
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import SpanLimits, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace import Link, SpanContext, Status, StatusCode, TraceFlags

from . import _hpke, _sdk
from ._readable import REMOVED, SEALED, SEALED_BYTES, SEALED_VERSION
from ._sealer import Sealer

MARK = "sessionist-self-test-content"
_LIMIT = 32  # an attribute length limit far below the sealed value's length
_READABLE_NAME = "gen_ai.request.model"
_READABLE_VALUE = "self-test"


class SelfTestError(RuntimeError):
    """Content would stay readable on this SDK, so the sealer did not start."""


def _fail(what: str) -> SelfTestError:
    hint = ""
    if not _sdk.HAS_ENDING_HOOK:
        hint = f" This SDK has no span ending hook; opentelemetry-sdk {_sdk.LOWEST_SDK_VERSION} or later is required."
    return SelfTestError(
        f"sessionist.seal self-test failed on opentelemetry-sdk {_sdk.SDK_VERSION}: {what}.{hint} "
        "Content would leave unsealed, so the sealer did not start. "
        f"Tested SDK versions: {', '.join(_sdk.TESTED_SDK_VERSIONS)}."
    )


def _expected_length(attributes: Any) -> int:
    sealed_bytes = attributes[SEALED_BYTES] + _hpke.ENC_BYTES + _hpke.TAG_BYTES
    return 4 * ((sealed_bytes + 2) // 3)


def _check_sealed(attributes: Any, what: str) -> None:
    if REMOVED in attributes or SEALED not in attributes:
        raise _fail(f"the {what} was not sealed")
    if attributes.get(SEALED_VERSION) != 1 or len(attributes[SEALED]) != _expected_length(attributes):
        raise _fail(f"the sealed value of the {what} was cut or changed")
    # Readable attributes are not checked here. The application's own limits can shorten or
    # drop them before the sealer sees them, and that must never stop the agent.


class _SpanCapture(SpanExporter):
    def __init__(self) -> None:
        self.seen: list[tuple[Any, str]] = []

    def export(self, spans: Any) -> SpanExportResult:
        for span in spans:
            text = repr(
                [
                    dict(span.attributes or {}),
                    span.status.description,
                    [dict(event.attributes or {}) for event in span.events],
                    [dict(link.attributes or {}) for link in span.links],
                ]
            )
            self.seen.append((span, text + span.to_json()))
        return SpanExportResult.SUCCESS

    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


class _LogCapture(_sdk.logs_export.LogRecordExporter):  # type: ignore[misc,name-defined]
    def __init__(self) -> None:
        self.seen: list[tuple[Any, str]] = []

    def export(self, batch: Any) -> Any:
        for item in batch:
            record = item.log_record
            self.seen.append((record, repr([record.body, dict(record.attributes or {})]) + item.to_json()))
        result = getattr(_sdk.logs_export, "LogRecordExportResult", None) or getattr(_sdk.logs_export, "LogExportResult")
        return result.SUCCESS

    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


def _span_part(sealer: Sealer) -> bool:
    """False when the SDK is disabled and there is nothing to test."""
    from ._processors import SealingSpanProcessor

    capture = _SpanCapture()
    provider = TracerProvider(
        sampler=ALWAYS_ON,
        resource=Resource.get_empty(),
        shutdown_on_exit=False,
        span_limits=SpanLimits(
            max_attributes=64,
            max_events=8,
            max_links=8,
            max_event_attributes=64,
            max_link_attributes=64,
            max_attribute_length=_LIMIT,
            max_span_attribute_length=_LIMIT,
        ),
    )
    # The exporting processor goes first, on purpose: for spans the order must not matter.
    provider.add_span_processor(SimpleSpanProcessor(capture))
    provider.add_span_processor(SealingSpanProcessor(_sealer=sealer, _self_test=False))
    other = SpanContext(trace_id=1, span_id=1, is_remote=False, trace_flags=TraceFlags(TraceFlags.SAMPLED))
    span = provider.get_tracer("sessionist.seal.selftest").start_span(
        "sessionist.seal.selftest",
        context=Context(),
        attributes={_READABLE_NAME: _READABLE_VALUE, "sessionist.selftest.content": MARK},
        links=[Link(other, {"sessionist.selftest.link": MARK})],
    )
    if not span.is_recording():
        return False
    span.add_event("sessionist.seal.selftest", {"sessionist.selftest.event": MARK})
    span.set_status(Status(StatusCode.ERROR, MARK))
    span.end()

    if len(capture.seen) != 1:
        raise _fail(f"{len(capture.seen)} spans reached the exporter where 1 was sent")
    exported, text = capture.seen[0]
    if MARK in text:
        raise _fail("the content of a span was still readable after sealing")
    _check_sealed(exported.attributes, "span")
    return True


class _Late(SpanProcessor):
    """Puts content on a span in its own ending hook. Added after the sealer, it runs once the
    span is sealed."""

    def _on_ending(self, span: Any) -> None:
        span.set_attribute("sessionist.selftest.late", MARK)
        span.add_event("sessionist.seal.selftest.late", {"sessionist.selftest.event": MARK})
        span.set_status(Status(StatusCode.ERROR, MARK))

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        pass

    def on_end(self, span: Any) -> None:
        pass

    def shutdown(self) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


@contextlib.contextmanager
def _quiet(name: str) -> Any:
    """An SDK that refuses a change to an ending span says so in its log each time. Those lines
    are about the self-test's own span, so they are kept out of the application's log."""
    target = logging.getLogger(name)
    before = target.level
    target.setLevel(logging.CRITICAL)
    try:
        yield
    finally:
        target.setLevel(before)


def _late_part(sealer: Sealer) -> None:
    """A processor added after the sealer puts content on the span once it is sealed. The
    exporter, added ahead of both, must not be handed it."""
    from ._processors import SealingSpanProcessor

    capture = _SpanCapture()
    provider = TracerProvider(sampler=ALWAYS_ON, resource=Resource.get_empty(), shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(capture))
    provider.add_span_processor(SealingSpanProcessor(_sealer=sealer, _self_test=False, _quiet=True))
    provider.add_span_processor(_Late())
    span = provider.get_tracer("sessionist.seal.selftest").start_span(
        "sessionist.seal.selftest",
        context=Context(),
        attributes={_READABLE_NAME: _READABLE_VALUE, "sessionist.selftest.content": MARK},
    )
    if not span.is_recording():
        return
    with _quiet("opentelemetry.sdk.trace"):
        span.end()

    if len(capture.seen) != 1:
        raise _fail(f"{len(capture.seen)} spans reached the exporter where 1 was sent")
    exported, text = capture.seen[0]
    if MARK in text:
        raise _fail("content put on a span after sealing, by a processor added after the sealer, was still readable")
    if SEALED not in exported.attributes:
        raise _fail("a span lost its sealed value when content was put on it after sealing")


def _log_part(sealer: Sealer) -> None:
    from ._processors import SealingLogRecordProcessor

    capture = _LogCapture()
    provider = _sdk.logs_sdk.LoggerProvider(resource=Resource.get_empty(), shutdown_on_exit=False)
    provider.add_log_record_processor(_sdk.logs_export.SimpleLogRecordProcessor(capture))
    _sdk.place_first(provider, SealingLogRecordProcessor(_sealer=sealer, _self_test=False))
    provider.get_logger("sessionist.seal.selftest").emit(
        _sdk.logs_api.LogRecord(
            context=Context(),
            body=MARK,
            severity_number=_sdk.logs_api.SeverityNumber.INFO,
            attributes={_READABLE_NAME: _READABLE_VALUE, "sessionist.selftest.content": MARK},
        )
    )
    if len(capture.seen) != 1:
        raise _fail(f"{len(capture.seen)} log records reached the exporter where 1 was sent")
    record, text = capture.seen[0]
    if MARK in text:
        raise _fail("the content of a log record was still readable after sealing")
    _check_sealed(record.attributes, "log record")


def run() -> None:
    """Raises :class:`SelfTestError` unless a span and a log record came out sealed."""
    # Any 32 bytes are an X25519 public key. These are random, so no private key for them exists
    # anywhere and what the self-test seals can never be opened.
    sealer = Sealer(os.urandom(32), None)
    try:
        if _span_part(sealer):
            _late_part(sealer)
            _log_part(sealer)
    except SelfTestError:
        raise
    except Exception as error:  # noqa: BLE001
        raise _fail(f"{type(error).__name__} while sealing a test span or log record") from error


_passed = False
_lock = threading.Lock()


def ensure() -> None:
    """Runs the self-test the first time it is called in a process."""
    global _passed
    if _passed:
        return
    with _lock:
        if not _passed:
            run()
            _passed = True

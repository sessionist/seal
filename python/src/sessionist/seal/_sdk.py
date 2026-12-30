# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""Every point where this package touches the OpenTelemetry SDK, and the only module that uses
the SDK's private names.

A span is sealed in the hook the SDK calls while the span is ending. On opentelemetry-sdk 1.40
to 1.45 the public setters refuse there, because the end time is already set; from 1.46 they
work. So this module never calls them: it replaces the span's contents through the private
members listed in PRIVATE_NAMES, which behaves the same on every version tested. A new SDK
version can rename them. The self-test at startup (``_selftest``) exercises each one and stops
the sealer from starting if content would stay readable."""

from __future__ import annotations

import contextlib
import importlib.metadata
from collections.abc import Mapping, Sequence
from typing import Any

from opentelemetry.attributes import BoundedAttributes
from opentelemetry.sdk.trace import Event, SpanProcessor
from opentelemetry.trace import Link, Status

from ._bundle import EventView, LinkView, LogView, SpanView

try:  # opentelemetry-sdk 1.46 and later
    from opentelemetry import logs as logs_api
    from opentelemetry.sdk import logs as logs_sdk
    from opentelemetry.sdk.logs import export as logs_export
except ImportError:  # 1.40 to 1.45
    from opentelemetry import _logs as logs_api  # type: ignore[no-redef]
    from opentelemetry.sdk import _logs as logs_sdk  # type: ignore[no-redef]
    from opentelemetry.sdk._logs import export as logs_export  # type: ignore[no-redef]

PRIVATE_NAMES = (
    "opentelemetry.sdk.trace.SpanProcessor._on_ending",
    "opentelemetry.sdk.trace.Span._lock",
    "opentelemetry.sdk.trace.Span._attributes",
    "opentelemetry.sdk.trace.Span._status",
    "opentelemetry.sdk.trace.Span._events",
    "opentelemetry.sdk.trace.Span._links",
    "opentelemetry.sdk.trace.Span._is_mutable",  # 1.46 and later; used when it is there
    "opentelemetry.sdk.util.BoundedList._dq",
    "opentelemetry.attributes.BoundedAttributes._extended_attributes",
    "LoggerProvider._multi_log_record_processor",
    "SynchronousMultiLogRecordProcessor._log_record_processors",
    "SynchronousMultiLogRecordProcessor._lock",
)

TESTED_SDK_VERSIONS = ("1.40.0", "1.45.2", "1.46.2")
LOWEST_SDK_VERSION = "1.40.0"

SDK_VERSION = importlib.metadata.version("opentelemetry-sdk")
HAS_ENDING_HOOK = hasattr(SpanProcessor, "_on_ending")

# opentelemetry.trace.SpanKind by name, to the number OTLP gives it.
_KIND = {"INTERNAL": 1, "SERVER": 2, "CLIENT": 3, "PRODUCER": 4, "CONSUMER": 5}


def read_span(span: Any) -> SpanView:
    context = span.get_span_context()
    parent = span.parent
    status = span.status
    return SpanView(
        trace_id=context.trace_id,
        span_id=context.span_id,
        parent_span_id=parent.span_id if parent is not None else None,
        name=span.name,
        kind=_KIND.get(getattr(span.kind, "name", ""), 0),
        start_time=span.start_time,
        end_time=span.end_time,
        attributes=span.attributes or {},
        status_code=status.status_code.value,
        status_message=status.description,
        events=[EventView(event.name, event.timestamp, event.attributes or {}) for event in span.events],
        links=[LinkView(link.context.trace_id, link.context.span_id, link.attributes or {}) for link in span.links],
    )


def _bounded(values: Mapping[str, Any], old: Any, *, immutable: bool = True, extended: bool | None = None) -> BoundedAttributes:
    """A replacement for ``old`` holding ``values``. It is built with no count or length limit:
    what is kept already passed the limits once, and the sealed value must not be cut."""
    if extended is None:
        extended = bool(getattr(old, "_extended_attributes", False))
    new = BoundedAttributes(None, values, immutable=immutable, max_value_len=None, extended_attributes=extended)
    new.dropped = getattr(old, "dropped", 0)
    return new


def _locked(span: Any) -> Any:
    """The span's own lock. The readable copy a processor is handed in ``on_end`` has none, and
    nothing else is changing it there."""
    lock = getattr(span, "_lock", None)
    return lock if lock is not None else contextlib.nullcontext()


def still_ending(span: Any) -> bool:
    """True while the span still takes changes through its own methods: inside the ending hooks
    on opentelemetry-sdk 1.46 and later. Earlier versions refuse there, and so does the readable
    copy handed to ``on_end``."""
    check = getattr(span, "_is_mutable", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # noqa: BLE001
        return False


def span_key(span: Any) -> tuple[int, int]:
    context = span.get_span_context()
    return (context.trace_id, context.span_id)


def replace_span(
    span: Any,
    attributes: Mapping[str, Any],
    clear_status_message: bool,
    events: Sequence[Mapping[str, Any] | None],
    links: Sequence[Mapping[str, Any] | None],
) -> None:
    """Replaces what the span carries. ``events`` and ``links`` are in the span's own order: a
    mapping is that item's new attributes, None leaves the item as it is.

    While the span is still ending its new attributes are left writable, as the SDK's own are,
    so that a processor whose ending hook runs later can still call ``set_attribute`` without an
    error; the SDK closes them when the hooks have run, and the sealer looks at the span again
    after each such call (``_processors``)."""
    with _locked(span):
        span._attributes = _bounded(attributes, span._attributes, immutable=not still_ending(span))
        if clear_status_message:
            span._status = Status(span._status.status_code)
        if any(item is not None for item in events):
            current = list(span._events)
            if len(current) != len(events):
                raise RuntimeError("the span's events changed while it was being sealed")
            rebuilt = [
                event if kept is None else Event(event.name, _bounded(kept, event.attributes), event.timestamp)
                for event, kept in zip(current, events)
            ]
            span._events._dq.clear()
            span._events._dq.extend(rebuilt)
        if any(item is not None for item in links):
            current = list(span._links)
            if len(current) != len(links):
                raise RuntimeError("the span's links changed while it was being sealed")
            rebuilt = [
                link if kept is None else Link(link.context, _bounded(kept, link.attributes))
                for link, kept in zip(current, links)
            ]
            span._links._dq.clear()
            span._links._dq.extend(rebuilt)


def empty_span(span: Any, attributes: Mapping[str, Any]) -> None:
    """The last resort when sealing a span failed part way: every attribute of the span, its
    events and its links is removed, and the status message with them."""
    with _locked(span):
        span._attributes = _bounded(attributes, span._attributes, immutable=not still_ending(span))
        span._status = Status(span._status.status_code)
        events = [Event(event.name, _bounded({}, event.attributes), event.timestamp) for event in span._events]
        span._events._dq.clear()
        span._events._dq.extend(events)
        links = [Link(link.context, _bounded({}, link.attributes)) for link in span._links]
        span._links._dq.clear()
        span._links._dq.extend(links)


def read_log(log_record: Any) -> LogView:
    record = log_record.log_record
    return LogView(
        trace_id=int(getattr(record, "trace_id", 0) or 0),
        span_id=int(getattr(record, "span_id", 0) or 0),
        timestamp=record.timestamp,
        observed_timestamp=record.observed_timestamp,
        severity_number=getattr(record.severity_number, "value", None),
        severity_text=record.severity_text,
        event_name=getattr(record, "event_name", None),
        body=record.body,
        attributes=record.attributes or {},
    )


def replace_log(log_record: Any, attributes: Mapping[str, Any]) -> None:
    """Replaces a log record's attributes and removes its body. A log record handed to a
    processor is writable, so this uses no private name."""
    record = log_record.log_record
    record.attributes = _bounded(attributes, record.attributes, immutable=False, extended=True)
    record.body = None
    # opentelemetry-sdk 1.46 keeps the exception object beside the attributes it made from it.
    if getattr(record, "exception", None) is not None:
        record.exception = None


def place_first(logger_provider: Any, processor: Any) -> None:
    """Puts ``processor`` ahead of every other log record processor of the provider.

    Log record processors run in the order they were added, and one that exports does so as
    soon as it is called. A sealer added after it would change the record too late."""
    holder = getattr(logger_provider, "_multi_log_record_processor", None)
    processors = getattr(holder, "_log_record_processors", None)
    lock = getattr(holder, "_lock", None)
    if not isinstance(processors, tuple) or lock is None:
        raise RuntimeError(
            f"sessionist.seal cannot order the log record processors of this logger provider on opentelemetry-sdk {SDK_VERSION}"
        )
    if "Concurrent" in type(holder).__name__:
        raise RuntimeError(
            "sessionist.seal cannot seal log records for a logger provider that runs its processors concurrently: "
            "an exporting processor could run before the sealer"
        )
    with lock:
        holder._log_record_processors = (processor,) + tuple(p for p in holder._log_record_processors if p is not processor)

# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""The bundle (format section 3): the span or log record as it stood, in OTLP's JSON encoding.

Values are typed the way this SDK's OTLP exporter types them, in the same order of checks, so
that an opened span equals what an unsealed export would have carried."""

from __future__ import annotations

import base64
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

FORMAT_VERSION = 1

_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1


class Unencodable(Exception):
    """A value OTLP has no encoding for. The SDK's exporter drops such an attribute too."""


@dataclass
class EventView:
    name: str
    timestamp: int | None
    attributes: Mapping[str, Any]


@dataclass
class LinkView:
    trace_id: int
    span_id: int
    attributes: Mapping[str, Any]


@dataclass
class SpanView:
    trace_id: int
    span_id: int
    parent_span_id: int | None
    name: str
    kind: int  # the OTLP number: 1 internal, 2 server, 3 client, 4 producer, 5 consumer
    start_time: int | None
    end_time: int | None
    attributes: Mapping[str, Any]
    status_code: int  # the OTLP number: 0 unset, 1 ok, 2 error
    status_message: str | None
    events: Sequence[EventView] = field(default_factory=list)
    links: Sequence[LinkView] = field(default_factory=list)


@dataclass
class LogView:
    trace_id: int
    span_id: int
    timestamp: int | None
    observed_timestamp: int | None
    severity_number: int | None
    severity_text: str | None
    event_name: str | None
    body: Any
    attributes: Mapping[str, Any]


def trace_id_hex(trace_id: int) -> str:
    return format(trace_id, "032x")


def span_id_hex(span_id: int) -> str:
    return format(span_id, "016x")


def any_value(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, int):
        if not _INT64_MIN <= value <= _INT64_MAX:
            raise Unencodable("an integer outside 64 bits")
        return {"intValue": str(value)}
    if isinstance(value, float):
        if math.isnan(value):
            return {"doubleValue": "NaN"}
        if math.isinf(value):
            return {"doubleValue": "Infinity" if value > 0 else "-Infinity"}
        return {"doubleValue": value}
    if isinstance(value, bytes):
        return {"bytesValue": base64.b64encode(value).decode("ascii")}
    if isinstance(value, Sequence):
        return {"arrayValue": {"values": [any_value(item) for item in value]}}
    if isinstance(value, Mapping):
        return {"kvlistValue": {"values": [{"key": str(key), "value": any_value(item)} for key, item in value.items()]}}
    raise Unencodable(type(value).__name__)


def attributes(values: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    out = []
    for key, value in (values or {}).items():
        try:
            out.append({"key": key, "value": any_value(value)})
        except Unencodable:
            continue
    return out


def span_document(view: SpanView) -> dict[str, Any]:
    span: dict[str, Any] = {"traceId": trace_id_hex(view.trace_id), "spanId": span_id_hex(view.span_id)}
    if view.parent_span_id:
        span["parentSpanId"] = span_id_hex(view.parent_span_id)
    span["name"] = view.name
    span["kind"] = view.kind
    if view.start_time is not None:
        span["startTimeUnixNano"] = str(view.start_time)
    if view.end_time is not None:
        span["endTimeUnixNano"] = str(view.end_time)
    span["attributes"] = attributes(view.attributes)
    events = []
    for event in view.events:
        item: dict[str, Any] = {}
        if event.timestamp is not None:
            item["timeUnixNano"] = str(event.timestamp)
        item["name"] = event.name
        item["attributes"] = attributes(event.attributes)
        events.append(item)
    span["events"] = events
    span["links"] = [
        {"traceId": trace_id_hex(link.trace_id), "spanId": span_id_hex(link.span_id), "attributes": attributes(link.attributes)}
        for link in view.links
    ]
    status: dict[str, Any] = {"code": view.status_code}
    if view.status_message:
        status["message"] = view.status_message
    span["status"] = status
    return {"v": FORMAT_VERSION, "span": span}


def log_document(view: LogView) -> dict[str, Any]:
    record: dict[str, Any] = {}
    if view.timestamp:
        record["timeUnixNano"] = str(view.timestamp)
    if view.observed_timestamp:
        record["observedTimeUnixNano"] = str(view.observed_timestamp)
    if view.severity_number:
        record["severityNumber"] = view.severity_number
    if view.severity_text:
        record["severityText"] = view.severity_text
    if view.event_name:
        record["eventName"] = view.event_name
    if view.body is not None:
        record["body"] = any_value(view.body)
    record["attributes"] = attributes(view.attributes)
    if view.trace_id:
        record["traceId"] = trace_id_hex(view.trace_id)
    if view.span_id:
        record["spanId"] = span_id_hex(view.span_id)
    return {"v": FORMAT_VERSION, "logRecord": record}


def to_bytes(document: dict[str, Any]) -> bytes:
    """One JSON document in UTF-8. A string that UTF-8 cannot carry (a lone surrogate) is
    written with JSON escapes instead, which every JSON reader accepts."""
    try:
        return json.dumps(document, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(document, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def span_info(trace_id: int, span_id: int) -> bytes:
    return f"sessionist.sealed/{FORMAT_VERSION} span {trace_id_hex(trace_id)} {span_id_hex(span_id)}".encode("ascii")


def log_info(trace_id: int, span_id: int) -> bytes:
    return f"sessionist.sealed/{FORMAT_VERSION} log {trace_id_hex(trace_id)} {span_id_hex(span_id)}".encode("ascii")

# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

from __future__ import annotations

import logging
from typing import Any

import pytest
from helpers import Tracing, WireLogExporter, attribute_map, logs_api, logs_export, logs_sdk, new_logger_provider
from opener import Keys, open_bundle

from sessionist.seal import SealingLogRecordProcessor, _bundle, _hpke, _sdk, _sealer

ZERO_TRACE = "0" * 32
ZERO_SPAN = "0" * 16
OWN = {"sessionist.sealed", "sessionist.sealed.v", "sessionist.sealed.key", "sessionist.sealed.bytes"}


class Before(logs_sdk.LogRecordProcessor):
    """Notes each log record as it stood before sealing. It is added ahead of the sealer."""

    def __init__(self) -> None:
        self.documents: list[dict[str, Any]] = []

    def on_emit(self, log_record: Any) -> None:
        self.documents.append(_bundle.log_document(_sdk.read_log(log_record)))

    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


class Logging:
    def __init__(self, **sealer: Any) -> None:
        self.provider = new_logger_provider()
        self.before = Before()
        self.exporter = WireLogExporter()
        self.provider.add_log_record_processor(self.before)
        self.provider.add_log_record_processor(SealingLogRecordProcessor(**sealer))
        self.provider.add_log_record_processor(logs_export.SimpleLogRecordProcessor(self.exporter))
        self.logger = self.provider.get_logger("tests")

    def emit(self, **members: Any) -> None:
        self.logger.emit(logs_api.LogRecord(**members))

    @property
    def original(self) -> dict[str, Any]:
        assert len(self.before.documents) == 1
        return self.before.documents[0]


def details(**extra: Any) -> dict[str, Any]:
    members: dict[str, Any] = {
        "body": "SECRET-body",
        "severity_number": logs_api.SeverityNumber.INFO,
        "severity_text": "INFO",
        "event_name": "gen_ai.client.inference.operation.details",
        "attributes": {
            "gen_ai.operation.name": "chat",
            "gen_ai.request.model": "m-1",
            "gen_ai.input.messages": "SECRET-messages",
            "gen_ai.conversation.id": "conv-SECRET",
        },
    }
    members.update(extra)
    return members


def test_a_log_record_is_sealed_and_opens_to_what_it_was(keys: Keys) -> None:
    logs = Logging(public_key=keys.public_key)
    logs.emit(**details())
    document = logs.exporter.document
    assert b"SECRET" not in logs.exporter.wire
    assert "body" not in document
    assert document["eventName"] == "gen_ai.client.inference.operation.details"
    assert document["severityNumber"] == 9 and document["severityText"] == "INFO"
    assert set(logs.exporter.attributes) == {"gen_ai.operation.name", "gen_ai.request.model"} | OWN
    bundle = open_bundle(logs.exporter.attributes, "log", ZERO_TRACE, ZERO_SPAN, keys.private_raw)
    assert bundle == logs.original
    record = bundle["logRecord"]
    assert record["body"] == {"stringValue": "SECRET-body"}
    assert attribute_map(record["attributes"])["gen_ai.input.messages"] == "SECRET-messages"
    assert "traceId" not in record and "spanId" not in record


def test_a_log_record_inside_a_span_is_bound_to_that_span(keys: Keys) -> None:
    logs = Logging(public_key=keys.public_key)
    tracing = Tracing(public_key=keys.public_key)
    with tracing.tracer.start_as_current_span("chat") as span:
        logs.emit(**details())
        context = span.get_span_context()
    trace_id, span_id = format(context.trace_id, "032x"), format(context.span_id, "016x")
    assert (logs.exporter.document["traceId"], logs.exporter.document["spanId"]) == (trace_id, span_id)
    bundle = open_bundle(logs.exporter.attributes, "log", trace_id, span_id, keys.private_raw)
    assert bundle == logs.original
    assert bundle["logRecord"]["traceId"] == trace_id
    with pytest.raises(Exception):
        open_bundle(logs.exporter.attributes, "log", ZERO_TRACE, ZERO_SPAN, keys.private_raw)
    with pytest.raises(Exception):
        open_bundle(logs.exporter.attributes, "span", trace_id, span_id, keys.private_raw)


def test_a_structured_body_is_sealed_whole(keys: Keys) -> None:
    logs = Logging(public_key=keys.public_key)
    logs.emit(body={"role": "user", "parts": ["SECRET-part", 3, True, None, 1.5]}, attributes={"gen_ai.request.model": "m-1"})
    assert b"SECRET" not in logs.exporter.wire
    bundle = open_bundle(logs.exporter.attributes, "log", ZERO_TRACE, ZERO_SPAN, keys.private_raw)
    assert bundle == logs.original
    assert bundle["logRecord"]["body"] == {
        "kvlistValue": {
            "values": [
                {"key": "role", "value": {"stringValue": "user"}},
                {
                    "key": "parts",
                    "value": {
                        "arrayValue": {
                            "values": [{"stringValue": "SECRET-part"}, {"intValue": "3"}, {"boolValue": True}, {}, {"doubleValue": 1.5}]
                        }
                    },
                },
            ]
        }
    }


def test_the_conversation_id_of_a_log_record_is_hashed(keys: Keys) -> None:
    logs = Logging(public_key=keys.public_key, hash_secret=keys.hash_secret)
    logs.emit(**details())
    assert logs.exporter.attributes["gen_ai.conversation.id"].startswith("h1:")
    assert b"conv-SECRET" not in logs.exporter.wire


def test_a_log_record_with_nothing_to_seal_is_left_as_it_is(keys: Keys) -> None:
    logs = Logging(public_key=keys.public_key)
    logs.emit(event_name="gen_ai.evaluation.result", attributes={"gen_ai.evaluation.name": "relevance", "gen_ai.evaluation.score.value": 0.9})
    assert logs.exporter.document == logs.original["logRecord"]


def test_with_no_key_a_log_records_content_is_removed() -> None:
    logs = Logging()
    logs.emit(**details())
    assert b"SECRET" not in logs.exporter.wire
    assert "body" not in logs.exporter.document
    assert logs.exporter.attributes == {"gen_ai.operation.name": "chat", "gen_ai.request.model": "m-1", "sessionist.sealed.removed": "no_key"}


def test_a_failure_while_sealing_a_log_record_removes_its_content(keys: Keys, monkeypatch: pytest.MonkeyPatch) -> None:
    logs = Logging(public_key=keys.public_key)

    def fail(*args: object, **kwargs: object) -> bytes:
        raise RuntimeError("no entropy")

    monkeypatch.setattr(_hpke, "seal", fail)
    logs.emit(**details())
    assert b"SECRET" not in logs.exporter.wire
    assert logs.exporter.attributes["sessionist.sealed.removed"] == "error"


def test_a_failure_inside_the_sealer_empties_the_log_record(keys: Keys, monkeypatch: pytest.MonkeyPatch) -> None:
    logs = Logging(public_key=keys.public_key)

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("the SDK changed")

    monkeypatch.setattr(_sealer.Sealer, "log", fail)
    logs.logger.emit(logs_api.LogRecord(**details()))
    assert b"SECRET" not in logs.exporter.wire
    assert logs.exporter.records[0].log_record.body is None
    assert dict(logs.exporter.records[0].log_record.attributes) == {"sessionist.sealed.removed": "error"}


def test_a_log_attribute_length_limit_does_not_cut_the_sealed_value(keys: Keys, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT", "32")
    logs = Logging(public_key=keys.public_key)
    logs.emit(**details())
    assert len(logs.exporter.attributes["sessionist.sealed"]) > 32
    assert open_bundle(logs.exporter.attributes, "log", ZERO_TRACE, ZERO_SPAN, keys.private_raw) == logs.original


def test_records_from_the_logging_module_are_sealed(keys: Keys) -> None:
    handler_class = getattr(logs_sdk, "LoggingHandler", None)
    if handler_class is None:
        pytest.skip("this SDK has no LoggingHandler")
    logs = Logging(public_key=keys.public_key)
    logger = logging.getLogger("tests.sealed")
    logger.propagate = False
    handler = handler_class(logger_provider=logs.provider)
    logger.addHandler(handler)
    try:
        try:
            raise ValueError("SECRET-exception")
        except ValueError:
            logger.exception("lookup failed for %s", "SECRET-user")
    finally:
        logger.removeHandler(handler)
    assert b"SECRET" not in logs.exporter.wire
    assert "body" not in logs.exporter.document
    assert logs.exporter.attributes.get("exception.type") == "ValueError"
    bundle = open_bundle(logs.exporter.attributes, "log", ZERO_TRACE, ZERO_SPAN, keys.private_raw)
    assert "SECRET-user" in str(bundle["logRecord"]["body"])
    assert attribute_map(bundle["logRecord"]["attributes"])["exception.message"] == "SECRET-exception"


def test_a_sealer_added_after_an_exporter_is_too_late_which_is_why_install_puts_it_first(keys: Keys) -> None:
    provider = new_logger_provider()
    exporter = WireLogExporter()
    provider.add_log_record_processor(logs_export.SimpleLogRecordProcessor(exporter))
    sealer = SealingLogRecordProcessor(public_key=keys.public_key)
    provider.add_log_record_processor(sealer)
    provider.get_logger("tests").emit(logs_api.LogRecord(**details()))
    assert b"SECRET" in exporter.wire

    _sdk.place_first(provider, sealer)
    provider.get_logger("tests").emit(logs_api.LogRecord(**details()))
    assert exporter.wire.count(b"SECRET-body") == 1
    assert "body" not in exporter.documents[1]

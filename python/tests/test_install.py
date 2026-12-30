# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

from __future__ import annotations

import logging

import pytest
from helpers import WireLogExporter, WireSpanExporter, attribute_map, logs_api, logs_export, logs_sdk, new_logger_provider
from opener import Keys, open_bundle
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.sampling import ALWAYS_ON

from sessionist.seal import SealingLogRecordProcessor, SealingSpanProcessor, _sdk, install


def new_tracer_provider() -> tuple[TracerProvider, WireSpanExporter]:
    provider = TracerProvider(sampler=ALWAYS_ON, resource=Resource.get_empty(), shutdown_on_exit=False)
    exporter = WireSpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    return provider, exporter


def log_processors(provider: object) -> tuple:
    return provider._multi_log_record_processor._log_record_processors  # type: ignore[attr-defined]


def span_processors(provider: object) -> tuple:
    return provider._active_span_processor._span_processors  # type: ignore[attr-defined]


def test_install_seals_the_spans_and_log_records_of_the_given_providers(keys: Keys) -> None:
    tracer_provider, spans = new_tracer_provider()
    logger_provider = new_logger_provider()
    logs = WireLogExporter()
    logger_provider.add_log_record_processor(logs_export.SimpleLogRecordProcessor(logs))  # an exporter is already there

    install(tracer_provider, logger_provider, public_key=keys.public_key, hash_secret=keys.hash_secret)

    with tracer_provider.get_tracer("tests").start_as_current_span("chat", attributes={"gen_ai.input.messages": "SECRET-span"}):
        logger_provider.get_logger("tests").emit(logs_api.LogRecord(body="SECRET-log", attributes={"gen_ai.conversation.id": "c-1"}))
    assert b"SECRET" not in spans.wire and b"SECRET" not in logs.wire
    span, log = spans.document, logs.document
    assert open_bundle(spans.attributes, "span", span["traceId"], span["spanId"], keys.private_raw)["span"]["name"] == "chat"
    opened = open_bundle(logs.attributes, "log", log["traceId"], log["spanId"], keys.private_raw)
    assert opened["logRecord"]["body"] == {"stringValue": "SECRET-log"}
    assert attribute_map(log["attributes"])["gen_ai.conversation.id"].startswith("h1:")
    assert isinstance(log_processors(logger_provider)[0], SealingLogRecordProcessor)


def test_install_twice_adds_one_sealer(keys: Keys) -> None:
    tracer_provider, _ = new_tracer_provider()
    logger_provider = new_logger_provider()
    install(tracer_provider, logger_provider, public_key=keys.public_key)
    install(tracer_provider, logger_provider, public_key=keys.public_key)
    assert sum(isinstance(p, SealingSpanProcessor) for p in span_processors(tracer_provider)) == 1
    assert sum(isinstance(p, SealingLogRecordProcessor) for p in log_processors(logger_provider)) == 1


def test_install_without_a_logger_provider_seals_spans_and_warns(keys: Keys, caplog: pytest.LogCaptureFixture) -> None:
    tracer_provider, spans = new_tracer_provider()
    # A warning, not a note: default logging shows it, and it says log records are not sealed.
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        install(tracer_provider, public_key=keys.public_key)
    tracer_provider.get_tracer("tests").start_span("chat", attributes={"gen_ai.input.messages": "SECRET-span"}).end()
    assert b"SECRET" not in spans.wire
    assert [record.levelno for record in caplog.records] == [logging.WARNING]
    assert "No SDK logger provider was found, so log records are not sealed" in caplog.text
    assert "call install() after both providers are set up" in caplog.text


def test_a_logger_provider_set_up_after_install_is_sealed_from_the_next_span(
    keys: Keys, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    tracer_provider, _ = new_tracer_provider()
    late = new_logger_provider()
    logs = WireLogExporter()
    late.add_log_record_processor(logs_export.SimpleLogRecordProcessor(logs))
    current: dict[str, object] = {"provider": object()}  # no SDK logger provider yet
    monkeypatch.setattr(_sdk.logs_api, "get_logger_provider", lambda: current["provider"])
    install(tracer_provider, public_key=keys.public_key)

    tracer_provider.get_tracer("tests").start_span("before").end()
    assert not any(isinstance(p, SealingLogRecordProcessor) for p in log_processors(late))

    current["provider"] = late
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        tracer_provider.get_tracer("tests").start_span("after").end()
        tracer_provider.get_tracer("tests").start_span("again").end()
    late.get_logger("tests").emit(logs_api.LogRecord(body="SECRET-log"))
    assert b"SECRET" not in logs.wire
    assert isinstance(log_processors(late)[0], SealingLogRecordProcessor)
    assert sum(isinstance(p, SealingLogRecordProcessor) for p in log_processors(late)) == 1
    assert sum("set up after sessionist.seal.install()" in record.getMessage() for record in caplog.records) == 1


def test_a_late_logger_provider_that_cannot_be_sealed_never_raises_into_the_agent(
    keys: Keys, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    tracer_provider, spans = new_tracer_provider()
    current: dict[str, object] = {"provider": object()}
    monkeypatch.setattr(_sdk.logs_api, "get_logger_provider", lambda: current["provider"])
    install(tracer_provider, public_key=keys.public_key)

    class Odd:
        def add_log_record_processor(self, processor: object) -> None:
            pass

    current["provider"] = Odd()
    with caplog.at_level(logging.ERROR, logger="sessionist.seal"):
        tracer_provider.get_tracer("tests").start_span("chat", attributes={"gen_ai.input.messages": "SECRET-span"}).end()
    assert b"SECRET" not in spans.wire
    assert "could not seal a logger provider that was set up after install()" in caplog.text


def test_install_with_no_sdk_tracer_provider_refuses() -> None:
    with pytest.raises(RuntimeError, match="found no OpenTelemetry SDK tracer provider"):
        install()


def test_install_refuses_a_logger_provider_that_runs_its_processors_concurrently(keys: Keys) -> None:
    concurrent = getattr(logs_sdk, "ConcurrentMultiLogRecordProcessor", None)
    if concurrent is None:
        internal = __import__(logs_sdk.__name__ + "._internal", fromlist=["ConcurrentMultiLogRecordProcessor"])
        concurrent = internal.ConcurrentMultiLogRecordProcessor
    tracer_provider, _ = new_tracer_provider()
    logger_provider = logs_sdk.LoggerProvider(resource=Resource.get_empty(), shutdown_on_exit=False, multi_log_record_processor=concurrent())
    with pytest.raises(RuntimeError, match="concurrently"):
        install(tracer_provider, logger_provider, public_key=keys.public_key)
    logger_provider.shutdown()


def test_install_with_no_key_removes_content(caplog: pytest.LogCaptureFixture) -> None:
    tracer_provider, spans = new_tracer_provider()
    logger_provider = new_logger_provider()
    logs = WireLogExporter()
    logger_provider.add_log_record_processor(logs_export.SimpleLogRecordProcessor(logs))
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        install(tracer_provider, logger_provider)
    tracer_provider.get_tracer("tests").start_span("chat", attributes={"gen_ai.input.messages": "SECRET-span"}).end()
    logger_provider.get_logger("tests").emit(logs_api.LogRecord(body="SECRET-log"))
    assert b"SECRET" not in spans.wire and b"SECRET" not in logs.wire
    assert spans.attributes == {"sessionist.sealed.removed": "no_key"}
    assert logs.attributes == {"sessionist.sealed.removed": "no_key"}
    assert len(caplog.records) == 1

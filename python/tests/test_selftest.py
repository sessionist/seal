# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

from __future__ import annotations

import logging
from typing import Any

import pytest
from helpers import WireLogExporter, logs_api, logs_export, new_logger_provider
from opener import Keys
from opentelemetry import trace as trace_api
from opentelemetry.sdk.trace import Span

from sessionist.seal import SealingLogRecordProcessor, SealingSpanProcessor, SelfTestError, _processors, _sdk, _selftest, install


@pytest.fixture
def not_yet_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_selftest, "_passed", False)


def nothing(*args: Any, **kwargs: Any) -> None:
    pass


def test_it_passes_on_this_sdk() -> None:
    _selftest.run()


def test_it_says_nothing_in_the_applications_log(caplog: pytest.LogCaptureFixture) -> None:
    # It puts content on a sealed span on purpose, and on an SDK that refuses that, the SDK
    # says so. Neither belongs in the log of an application that is starting up.
    with caplog.at_level(logging.DEBUG):
        _selftest.run()
    assert [record.getMessage() for record in caplog.records if record.name.startswith(("sessionist", "opentelemetry"))] == []


def test_it_fails_when_content_put_on_a_sealed_span_would_stay_readable(monkeypatch: pytest.MonkeyPatch) -> None:
    # A sealer that never looks at a span again once it has sealed it.
    monkeypatch.setattr(SealingSpanProcessor, "_guard", nothing)
    monkeypatch.setattr(SealingSpanProcessor, "on_end", nothing)
    if hasattr(Span, "_is_mutable"):
        with pytest.raises(SelfTestError, match="put on a span after sealing"):
            _selftest.run()
    else:
        _selftest.run()  # this SDK takes no change to an ending span, so there is nothing to catch


def test_it_passes_whatever_the_applications_environment_says(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OTEL_TRACES_SAMPLER", "always_off")
    monkeypatch.setenv("OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT", "8")
    monkeypatch.setenv("OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", "1")
    _selftest.run()


def test_it_has_nothing_to_check_when_the_sdk_is_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OTEL_SDK_DISABLED", "true")
    _selftest.run()


def test_it_fails_when_a_span_is_not_changed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_sdk, "replace_span", nothing)
    with pytest.raises(SelfTestError) as raised:
        _selftest.run()
    message = str(raised.value)
    assert "still readable" in message and _sdk.SDK_VERSION in message and "did not start" in message
    assert _selftest.MARK not in message


def test_it_fails_when_the_ending_hook_is_never_called(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(SealingSpanProcessor, "_on_ending", nothing)
    with pytest.raises(SelfTestError, match="still readable"):
        _selftest.run()


def test_it_fails_when_changing_a_span_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: Any, **kwargs: Any) -> None:
        raise AttributeError("'Span' object has no attribute '_attributes'")

    monkeypatch.setattr(_sdk, "replace_span", fail)
    monkeypatch.setattr(_sdk, "empty_span", fail)
    with pytest.raises(SelfTestError, match="still readable"):
        _selftest.run()


def test_it_fails_when_the_sealed_value_is_cut(monkeypatch: pytest.MonkeyPatch) -> None:
    real = _sdk.replace_span

    def cut(span: Any, attributes: Any, *rest: Any) -> None:
        attributes = dict(attributes)
        attributes["sessionist.sealed"] = attributes["sessionist.sealed"][:32]
        real(span, attributes, *rest)

    monkeypatch.setattr(_sdk, "replace_span", cut)
    with pytest.raises(SelfTestError, match="cut"):
        _selftest.run()


def test_it_fails_when_the_log_sealer_is_not_first(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_sdk, "place_first", lambda provider, processor: provider.add_log_record_processor(processor))
    with pytest.raises(SelfTestError, match="log record was still readable"):
        _selftest.run()


def test_it_fails_when_a_log_record_is_not_changed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_sdk, "replace_log", nothing)
    with pytest.raises(SelfTestError, match="log record was still readable"):
        _selftest.run()


def test_it_names_the_lowest_sdk_when_there_is_no_ending_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(SealingSpanProcessor, "_on_ending", nothing)
    monkeypatch.setattr(_sdk, "HAS_ENDING_HOOK", False)
    with pytest.raises(SelfTestError, match="opentelemetry-sdk 1.40.0 or later is required"):
        _selftest.run()


def test_a_sealer_refuses_to_start_when_it_fails(keys: Keys, not_yet_run: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_sdk, "replace_span", nothing)
    with pytest.raises(SelfTestError):
        SealingSpanProcessor(public_key=keys.public_key)
    with pytest.raises(SelfTestError):
        SealingLogRecordProcessor(public_key=keys.public_key)
    with pytest.raises(SelfTestError):
        install(trace_api.NoOpTracerProvider.__new__(_FakeProvider))


class _FakeProvider:
    def add_span_processor(self, processor: Any) -> None:
        raise AssertionError("a sealer was added although the self-test failed")


def test_it_runs_once_in_a_process(keys: Keys, not_yet_run: None, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = []
    real = _selftest.run
    monkeypatch.setattr(_selftest, "run", lambda: (runs.append(1), real())[1])
    SealingSpanProcessor(public_key=keys.public_key)
    SealingLogRecordProcessor(public_key=keys.public_key)
    SealingSpanProcessor()
    assert len(runs) == 1


def test_what_it_seals_cannot_be_opened_and_reaches_no_exporter_of_the_application(keys: Keys, not_yet_run: None) -> None:
    provider = new_logger_provider()
    exporter = WireLogExporter()
    provider.add_log_record_processor(logs_export.SimpleLogRecordProcessor(exporter))
    _processors.install(_FakeTracerProvider(), provider, public_key=keys.public_key)
    assert exporter.documents == []
    provider.get_logger("tests").emit(logs_api.LogRecord(body="after"))
    assert len(exporter.documents) == 1


class _FakeTracerProvider:
    def __init__(self) -> None:
        self.added: list[Any] = []

    def add_span_processor(self, processor: Any) -> None:
        self.added.append(processor)

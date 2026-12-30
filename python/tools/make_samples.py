# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""Writes the Python sealer's sample files under format/samples/python/.

Each file holds one span or log record as an exporter received it after sealing, and the bundle
an opener must get back from it. The other language's test opener opens these files, and the
Sessionist tool's tests do too. Sealing uses a new ephemeral key every time, so running this
again changes the files; they are regenerated only when the format or the samples change.

    python tools/make_samples.py

It makes the test keys the first time it runs. The test keys are public: nothing real is ever
sealed to them. This script is not part of the package."""

from __future__ import annotations

import base64
import importlib.metadata
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from opentelemetry import trace as trace_api
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.sdk.trace.id_generator import IdGenerator
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace import Link, NonRecordingSpan, SpanContext, SpanKind, Status, StatusCode, TraceFlags

from sessionist.seal import SealingLogRecordProcessor, SealingSpanProcessor, _bundle, _keys, _sdk

SAMPLES = Path(__file__).resolve().parents[2] / "format" / "samples"
KEYS = SAMPLES / "test-keys.json"

TRACE_ID = 0x5B8EFFF798038103D269B633813FC60C
SPAN_ID = 0xEEE19B7EC3C1B174
PARENT = SpanContext(trace_id=TRACE_ID, span_id=0xEEE19B7EC3C1B173, is_remote=False, trace_flags=TraceFlags(TraceFlags.SAMPLED))
LINKED = SpanContext(trace_id=0x0AF7651916CD43DD8448EB211C80319C, span_id=0xB7AD6B7169203331, is_remote=False, trace_flags=TraceFlags(TraceFlags.SAMPLED))
START = 1_544_712_660_000_000_000
SECOND = 1_000_000_000

MESSAGES = json.dumps(
    [{"role": "user", "parts": [{"type": "text", "content": "Where is my order? It was meant for Zoë, 東京都."}]}], ensure_ascii=False
)
ANSWER = json.dumps([{"role": "assistant", "parts": [{"type": "text", "content": "It ships tomorrow."}], "finish_reason": "stop"}])


def text_form(prefix: str, raw: bytes) -> str:
    return prefix + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_keys() -> dict[str, str]:
    if KEYS.exists():
        return json.loads(KEYS.read_text("utf-8"))
    private = X25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    private_raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    keys = {
        "note": "Test keys for the sample files. They are public. Never seal anything real to them.",
        "public_key": text_form(_keys.PUBLIC_KEY_PREFIX, public_raw),
        "private_key": text_form(_keys.PRIVATE_KEY_PREFIX, private_raw),
        "hash_secret": text_form(_keys.HASH_SECRET_PREFIX, bytes(range(32))),
        "key_id": _keys.key_id(public_raw),
    }
    SAMPLES.mkdir(parents=True, exist_ok=True)
    KEYS.write_text(json.dumps(keys, indent=2) + "\n", "utf-8")
    return keys


class FixedIds(IdGenerator):
    def generate_trace_id(self) -> int:
        return TRACE_ID

    def generate_span_id(self) -> int:
        return SPAN_ID


class Before(SpanProcessor):
    def __init__(self) -> None:
        self.documents: list[dict[str, Any]] = []

    def _on_ending(self, span: Any) -> None:
        self.documents.append(_bundle.span_document(_sdk.read_span(span)))


class After(SpanExporter):
    def __init__(self) -> None:
        self.documents: list[dict[str, Any]] = []

    def export(self, spans: Any) -> SpanExportResult:
        self.documents.extend(_bundle.span_document(_sdk.read_span(span))["span"] for span in spans)
        return SpanExportResult.SUCCESS

    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        pass


class LogBefore(_sdk.logs_sdk.LogRecordProcessor):
    def __init__(self) -> None:
        self.documents: list[dict[str, Any]] = []

    def on_emit(self, log_record: Any) -> None:
        self.documents.append(_bundle.log_document(_sdk.read_log(log_record)))

    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


class LogAfter(_sdk.logs_export.LogRecordExporter):
    def __init__(self) -> None:
        self.documents: list[dict[str, Any]] = []

    def export(self, batch: Any) -> Any:
        self.documents.extend(_bundle.log_document(_sdk.read_log(item))["logRecord"] for item in batch)
        result = getattr(_sdk.logs_export, "LogRecordExportResult", None) or getattr(_sdk.logs_export, "LogExportResult")
        return result.SUCCESS

    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


def seal_span(public_key: str | None, hash_secret: str | None) -> tuple[dict[str, Any], dict[str, Any]]:
    before, after = Before(), After()
    provider = TracerProvider(sampler=ALWAYS_ON, resource=Resource.get_empty(), shutdown_on_exit=False, id_generator=FixedIds())
    provider.add_span_processor(before)
    provider.add_span_processor(SimpleSpanProcessor(after))
    provider.add_span_processor(SealingSpanProcessor(public_key=public_key or "", hash_secret=hash_secret or ""))
    span = provider.get_tracer("samples").start_span(
        "chat gpt-4",
        context=trace_api.set_span_in_context(NonRecordingSpan(PARENT)),
        kind=SpanKind.CLIENT,
        start_time=START,
        attributes={
            "gen_ai.operation.name": "chat",
            "gen_ai.provider.name": "openai",
            "gen_ai.request.model": "gpt-4",
            "gen_ai.request.temperature": 0.2,
            "gen_ai.request.stream": False,
            "gen_ai.response.finish_reasons": ("stop",),
            "gen_ai.usage.input_tokens": 42,
            "gen_ai.usage.output_tokens": 7,
            "gen_ai.conversation.id": "customer-8841-chat-3",
            "gen_ai.system_instructions": "You are a support agent for an online shop.",
            "gen_ai.input.messages": MESSAGES,
            "gen_ai.output.messages": ANSWER,
            "gen_ai.agent.name": "x" * 300,
            "server.address": "llm.internal.example",
            "server.port": 443,
            "app.customer.tier": "gold",
            "app.retry.delays": (0.5, 1.5),
        },
        links=[Link(LINKED, {"gen_ai.operation.name": "invoke_agent", "app.reason": "handed over by the billing agent"})],
    )
    span.add_event(
        "exception",
        {"exception.type": "TimeoutError", "exception.message": "no answer from llm.internal.example after 30 s", "exception.stacktrace": "Traceback (most recent call last): ..."},
        timestamp=START + SECOND // 2,
    )
    span.set_status(Status(StatusCode.ERROR, "the provider timed out while answering customer 8841"))
    span.end(end_time=START + SECOND)
    return after.documents[0], before.documents[0]


def seal_log(public_key: str, hash_secret: str, in_span: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    before, after = LogBefore(), LogAfter()
    provider = _sdk.logs_sdk.LoggerProvider(resource=Resource.get_empty(), shutdown_on_exit=False)
    provider.add_log_record_processor(before)
    provider.add_log_record_processor(SealingLogRecordProcessor(public_key=public_key, hash_secret=hash_secret))
    provider.add_log_record_processor(_sdk.logs_export.SimpleLogRecordProcessor(after))
    here = SpanContext(trace_id=TRACE_ID, span_id=SPAN_ID, is_remote=False, trace_flags=TraceFlags(TraceFlags.SAMPLED))
    context = trace_api.set_span_in_context(NonRecordingSpan(here)) if in_span else trace_api.set_span_in_context(trace_api.INVALID_SPAN)
    provider.get_logger("samples").emit(
        _sdk.logs_api.LogRecord(
            timestamp=START + SECOND,
            observed_timestamp=START + SECOND + 1000,
            context=context,
            severity_number=_sdk.logs_api.SeverityNumber.INFO,
            severity_text="INFO",
            event_name="gen_ai.client.inference.operation.details",
            body={"note": "kept for the audit", "attempts": 2, "cached": False, "scores": [0.25, 0.75], "nothing": None},
            attributes={
                "gen_ai.operation.name": "chat",
                "gen_ai.request.model": "gpt-4",
                "gen_ai.conversation.id": "customer-8841-chat-3",
                "gen_ai.input.messages": MESSAGES,
                "gen_ai.output.messages": ANSWER,
            },
        )
    )
    return after.documents[0], before.documents[0]


def write(name: str, kind: str, sealed: dict[str, Any], bundle: dict[str, Any] | None) -> None:
    sample = {
        "format": _bundle.FORMAT_VERSION,
        "written_by": {
            "language": "python",
            "package": "sessionist " + importlib.metadata.version("sessionist"),
            "sdk": "opentelemetry-sdk " + _sdk.SDK_VERSION,
        },
        "kind": kind,
        "sealed": sealed,
        "bundle": bundle,
    }
    target = SAMPLES / "python" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(sample, indent=2, ensure_ascii=False) + "\n", "utf-8")
    print("wrote", target.relative_to(SAMPLES.parents[1]))


def main() -> None:
    keys = test_keys()
    public_key, hash_secret = keys["public_key"], keys["hash_secret"]

    sealed, bundle = seal_span(public_key, hash_secret)
    write("span.json", "span", sealed, bundle)

    sealed, bundle = seal_span(public_key, None)
    write("span-without-hash-secret.json", "span", sealed, bundle)

    sealed, bundle = seal_log(public_key, hash_secret, in_span=True)
    write("log.json", "log", sealed, bundle)

    sealed, bundle = seal_log(public_key, hash_secret, in_span=False)
    write("log-without-trace-context.json", "log", sealed, bundle)

    sealed, _ = seal_span(None, None)
    write("span-removed-no-key.json", "span", sealed, None)


if __name__ == "__main__":
    main()

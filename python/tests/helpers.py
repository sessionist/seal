# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""Providers and exporters for the tests. The exporters serialize to OTLP protobuf at the moment
they are handed the data, as a real exporter does, so a change made afterwards cannot hide what
went out."""

from __future__ import annotations

from typing import Any

from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.sdk.trace.sampling import ALWAYS_ON

from sessionist.seal import SealingSpanProcessor, _bundle, _sdk

try:
    from opentelemetry.exporter.otlp.proto.common.log_encoder import encode_logs
except ImportError:
    from opentelemetry.exporter.otlp.proto.common._log_encoder import encode_logs

logs_api = _sdk.logs_api
logs_sdk = _sdk.logs_sdk
logs_export = _sdk.logs_export


def plain(value: dict[str, Any]) -> Any:
    """An OTLP JSON AnyValue as a plain Python value, for comparing in tests."""
    if "stringValue" in value:
        return value["stringValue"]
    if "boolValue" in value:
        return value["boolValue"]
    if "intValue" in value:
        return int(value["intValue"])
    if "doubleValue" in value:
        return float(value["doubleValue"])
    if "arrayValue" in value:
        return [plain(item) for item in value["arrayValue"]["values"]]
    if "kvlistValue" in value:
        return {item["key"]: plain(item["value"]) for item in value["kvlistValue"]["values"]}
    if "bytesValue" in value:
        return value["bytesValue"]
    return None


def attribute_map(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {item["key"]: plain(item["value"]) for item in items}


class WireSpanExporter(SpanExporter):
    def __init__(self) -> None:
        self.wire = b""
        self.spans: list[Any] = []
        self.documents: list[dict[str, Any]] = []

    def export(self, spans: Any) -> SpanExportResult:
        self.wire += encode_spans(spans).SerializeToString()
        for span in spans:
            self.spans.append(span)
            self.documents.append(_bundle.span_document(_sdk.read_span(span))["span"])
        return SpanExportResult.SUCCESS

    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True

    @property
    def document(self) -> dict[str, Any]:
        assert len(self.documents) == 1, f"{len(self.documents)} spans were exported"
        return self.documents[0]

    @property
    def attributes(self) -> dict[str, Any]:
        return attribute_map(self.document["attributes"])


class WireLogExporter(logs_export.LogRecordExporter):
    def __init__(self) -> None:
        self.wire = b""
        self.records: list[Any] = []
        self.documents: list[dict[str, Any]] = []

    def export(self, batch: Any) -> Any:
        self.wire += encode_logs(batch).SerializeToString()
        for item in batch:
            self.records.append(item)
            self.documents.append(_bundle.log_document(_sdk.read_log(item))["logRecord"])
        result = getattr(logs_export, "LogRecordExportResult", None) or getattr(logs_export, "LogExportResult")
        return result.SUCCESS

    def shutdown(self, *args: Any, **kwargs: Any) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True

    @property
    def document(self) -> dict[str, Any]:
        assert len(self.documents) == 1, f"{len(self.documents)} log records were exported"
        return self.documents[0]

    @property
    def attributes(self) -> dict[str, Any]:
        return attribute_map(self.document["attributes"])


class Recorder(SpanProcessor):
    """Notes each span as it stood before sealing. Added ahead of the sealer, its ending hook
    runs first."""

    def __init__(self) -> None:
        self.documents: list[dict[str, Any]] = []

    def _on_ending(self, span: Any) -> None:
        self.documents.append(_bundle.span_document(_sdk.read_span(span)))

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        pass

    def on_end(self, span: Any) -> None:
        pass

    def shutdown(self) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


class Tracing:
    """A tracer provider with an exporter registered first and the sealer after it."""

    def __init__(self, *, public_key: str | None = None, hash_secret: str | None = None, sealer_first: bool = False, **provider: Any) -> None:
        self.provider = TracerProvider(sampler=ALWAYS_ON, resource=Resource.get_empty(), shutdown_on_exit=False, **provider)
        self.exporter = WireSpanExporter()
        self.recorder = Recorder()
        self.sealer = SealingSpanProcessor(public_key=public_key, hash_secret=hash_secret)
        self.provider.add_span_processor(self.recorder)
        if sealer_first:
            self.provider.add_span_processor(self.sealer)
            self.provider.add_span_processor(SimpleSpanProcessor(self.exporter))
        else:
            self.provider.add_span_processor(SimpleSpanProcessor(self.exporter))
            self.provider.add_span_processor(self.sealer)
        self.tracer = self.provider.get_tracer("tests")

    @property
    def original(self) -> dict[str, Any]:
        assert len(self.recorder.documents) == 1
        return self.recorder.documents[0]


def new_logger_provider() -> Any:
    return logs_sdk.LoggerProvider(resource=Resource.get_empty(), shutdown_on_exit=False)

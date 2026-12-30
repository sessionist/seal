# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

from __future__ import annotations

import hashlib
import hmac
import logging

import pytest
from helpers import Tracing, WireSpanExporter, attribute_map
from opener import Keys, open_bundle
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Span, SpanLimits, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace import Link, SpanContext, SpanKind, Status, StatusCode, TraceFlags

from sessionist.seal import SealingSpanProcessor, _hpke, _sdk

MESSAGES = '[{"role":"user","parts":[{"type":"text","content":"SECRET héllo 你好"}]}]'
OTHER = SpanContext(trace_id=0x11111111111111111111111111111111, span_id=0x2222222222222222, is_remote=False, trace_flags=TraceFlags(1))
OWN = {"sessionist.sealed", "sessionist.sealed.v", "sessionist.sealed.key", "sessionist.sealed.bytes"}


def chat_span(tracing: Tracing, **extra: object) -> None:
    attributes = {
        "gen_ai.operation.name": "chat",
        "gen_ai.request.model": "m-1",
        "gen_ai.usage.input_tokens": 42,
        "gen_ai.request.temperature": 0.5,
        "gen_ai.request.stream": True,
        "gen_ai.response.finish_reasons": ("stop",),
        "gen_ai.input.messages": MESSAGES,
        "app.customer": "SECRET-customer",
        "gen_ai.conversation.id": "conv-SECRET",
    }
    attributes.update(extra)
    span = tracing.tracer.start_span(
        "chat m-1",
        kind=SpanKind.CLIENT,
        attributes=attributes,
        links=[Link(OTHER, {"gen_ai.request.model": "m-1", "note": "SECRET-link"})],
    )
    span.add_event("exception", {"exception.type": "TimeoutError", "exception.message": "SECRET-event"})
    span.set_status(Status(StatusCode.ERROR, "SECRET-status"))
    span.end()


def open_span(tracing: Tracing, keys: Keys) -> dict:
    document = tracing.exporter.document
    return open_bundle(tracing.exporter.attributes, "span", document["traceId"], document["spanId"], keys.private_raw)


def test_content_does_not_reach_the_exporter(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    chat_span(tracing)
    document = tracing.exporter.document
    assert b"SECRET" not in tracing.exporter.wire
    assert "SECRET" not in tracing.exporter.spans[0].to_json()
    assert [item["key"] for item in document["attributes"]] == [
        "gen_ai.operation.name",
        "gen_ai.request.model",
        "gen_ai.usage.input_tokens",
        "gen_ai.request.temperature",
        "gen_ai.request.stream",
        "gen_ai.response.finish_reasons",
        "sessionist.sealed",
        "sessionist.sealed.v",
        "sessionist.sealed.key",
        "sessionist.sealed.bytes",
    ]
    attributes = tracing.exporter.attributes
    assert attributes["gen_ai.usage.input_tokens"] == 42
    assert attributes["gen_ai.response.finish_reasons"] == ["stop"]
    assert attributes["sessionist.sealed.v"] == 1
    assert attributes["sessionist.sealed.key"] == hashlib.sha256(keys.public_raw).digest()[:8].hex()
    assert document["status"] == {"code": 2}
    assert [(event["name"], attribute_map(event["attributes"])) for event in document["events"]] == [("exception", {"exception.type": "TimeoutError"})]
    assert [attribute_map(link["attributes"]) for link in document["links"]] == [{"gen_ai.request.model": "m-1"}]


def test_structure_stays_as_it_was(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    chat_span(tracing)
    sealed, original = tracing.exporter.document, tracing.original["span"]
    for member in ("traceId", "spanId", "name", "kind", "startTimeUnixNano", "endTimeUnixNano"):
        assert sealed[member] == original[member]
    assert sealed["kind"] == 3
    assert sealed["status"]["code"] == original["status"]["code"]
    assert [event["timeUnixNano"] for event in sealed["events"]] == [event["timeUnixNano"] for event in original["events"]]
    assert [(link["traceId"], link["spanId"]) for link in sealed["links"]] == [("11111111111111111111111111111111", "2222222222222222")]


def test_opens_to_the_span_as_it_stood(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    chat_span(tracing)
    bundle = open_span(tracing, keys)
    assert bundle == tracing.original
    span = bundle["span"]
    inside = attribute_map(span["attributes"])
    assert bundle["v"] == 1
    assert inside["gen_ai.input.messages"] == MESSAGES
    assert inside["app.customer"] == "SECRET-customer"
    assert inside["gen_ai.conversation.id"] == "conv-SECRET"
    assert inside["gen_ai.request.model"] == "m-1"
    assert span["status"] == {"code": 2, "message": "SECRET-status"}
    assert attribute_map(span["events"][0]["attributes"]) == {"exception.type": "TimeoutError", "exception.message": "SECRET-event"}
    assert attribute_map(span["links"][0]["attributes"]) == {"gen_ai.request.model": "m-1", "note": "SECRET-link"}
    assert list(inside)[:2] == ["gen_ai.operation.name", "gen_ai.request.model"]


def test_the_sealers_position_among_span_processors_does_not_matter(keys: Keys) -> None:
    for sealer_first in (True, False):
        tracing = Tracing(public_key=keys.public_key, sealer_first=sealer_first)
        chat_span(tracing)
        assert b"SECRET" not in tracing.exporter.wire
        assert open_span(tracing, keys) == tracing.original


def test_a_sealed_value_does_not_open_on_another_span(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    chat_span(tracing)
    document = tracing.exporter.document
    with pytest.raises(Exception):
        open_bundle(tracing.exporter.attributes, "span", document["traceId"], "2222222222222222", keys.private_raw)
    with pytest.raises(Exception):
        open_bundle(tracing.exporter.attributes, "log", document["traceId"], document["spanId"], keys.private_raw)
    with pytest.raises(Exception):
        open_bundle(tracing.exporter.attributes, "span", document["traceId"], document["spanId"], Keys().private_raw)


def test_conversation_id_is_hashed_when_the_secret_is_set(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key, hash_secret=keys.hash_secret)
    chat_span(tracing)
    expected = "h1:" + hmac.new(keys.secret_raw, b"conv-SECRET", hashlib.sha256).hexdigest()
    assert tracing.exporter.attributes["gen_ai.conversation.id"] == expected
    assert b"conv-SECRET" not in tracing.exporter.wire
    assert attribute_map(open_span(tracing, keys)["span"]["attributes"])["gen_ai.conversation.id"] == "conv-SECRET"

    again = Tracing(public_key=keys.public_key, hash_secret=keys.hash_secret)
    chat_span(again)
    assert again.exporter.attributes["gen_ai.conversation.id"] == expected

    other_secret = Tracing(public_key=keys.public_key, hash_secret=Keys(secret_raw=bytes(32)).hash_secret)
    chat_span(other_secret)
    assert other_secret.exporter.attributes["gen_ai.conversation.id"] != expected


def test_conversation_id_is_sealed_without_the_secret_or_when_not_a_string(keys: Keys) -> None:
    without = Tracing(public_key=keys.public_key)
    chat_span(without)
    assert "gen_ai.conversation.id" not in without.exporter.attributes

    number = Tracing(public_key=keys.public_key, hash_secret=keys.hash_secret)
    chat_span(number, **{"gen_ai.conversation.id": 12345})
    assert "gen_ai.conversation.id" not in number.exporter.attributes
    assert attribute_map(open_span(number, keys)["span"]["attributes"])["gen_ai.conversation.id"] == 12345


def test_a_span_with_nothing_to_seal_is_left_as_it_is(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    span = tracing.tracer.start_span("embeddings m-1", attributes={"gen_ai.operation.name": "embeddings", "gen_ai.usage.input_tokens": 3})
    span.add_event("retry", {"error.type": "timeout"})
    span.set_status(Status(StatusCode.OK))
    span.end()
    assert tracing.exporter.document == tracing.original["span"]
    assert not OWN & set(tracing.exporter.attributes)


def test_a_status_message_alone_is_sealed(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    span = tracing.tracer.start_span("chat m-1", attributes={"gen_ai.operation.name": "chat"})
    span.set_status(Status(StatusCode.ERROR, "SECRET-status"))
    span.end()
    assert b"SECRET" not in tracing.exporter.wire
    assert tracing.exporter.document["status"] == {"code": 2}
    assert open_span(tracing, keys)["span"]["status"] == {"code": 2, "message": "SECRET-status"}


def test_content_on_an_event_alone_is_sealed(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    span = tracing.tracer.start_span("chat m-1", attributes={"gen_ai.operation.name": "chat"})
    span.add_event("gen_ai.evaluation.result", {"gen_ai.evaluation.score.value": 0.9, "gen_ai.evaluation.explanation": "SECRET-why"})
    span.end()
    assert b"SECRET" not in tracing.exporter.wire
    assert attribute_map(tracing.exporter.document["events"][0]["attributes"]) == {"gen_ai.evaluation.score.value": 0.9}
    assert open_span(tracing, keys) == tracing.original


def test_a_long_value_under_a_readable_name_is_sealed(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    span = tracing.tracer.start_span(
        "chat",
        attributes={
            "gen_ai.request.model": "m" * 256,
            "gen_ai.response.model": "m" * 257,
            "gen_ai.agent.name": "你" * 86,  # 86 characters, 258 bytes
            "gen_ai.tool.name": "你" * 85,  # 255 bytes
            "gen_ai.response.finish_reasons": tuple("stop" for _ in range(16)),
            "gen_ai.request.encoding_formats": tuple("float" for _ in range(17)),
        },
    )
    span.end()
    assert set(tracing.exporter.attributes) - OWN == {"gen_ai.request.model", "gen_ai.tool.name", "gen_ai.response.finish_reasons"}
    assert open_span(tracing, keys) == tracing.original


def test_an_attribute_length_limit_does_not_cut_the_sealed_value(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key, span_limits=SpanLimits(max_attribute_length=64, max_span_attribute_length=64))
    chat_span(tracing)
    assert len(tracing.exporter.attributes["sessionist.sealed"]) > 64
    assert open_span(tracing, keys) == tracing.original


def test_dropped_counts_are_kept(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key, span_limits=SpanLimits(max_attributes=3, max_span_attributes=3))
    chat_span(tracing)
    assert tracing.exporter.spans[0].dropped_attributes == 6
    assert b"SECRET" not in tracing.exporter.wire
    assert open_span(tracing, keys) == tracing.original


def test_with_no_key_content_is_removed_and_the_agent_keeps_running(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        tracing = Tracing()
        chat_span(tracing)
        chat_span(tracing)
    assert b"SECRET" not in tracing.exporter.wire
    attributes = attribute_map(tracing.exporter.documents[0]["attributes"])
    assert attributes["sessionist.sealed.removed"] == "no_key"
    assert not OWN & set(attributes)
    assert attributes["gen_ai.request.model"] == "m-1"
    assert tracing.exporter.documents[0]["status"] == {"code": 2}
    said = [record.getMessage() for record in caplog.records]
    assert len(said) == 1 and "SESSIONIST_SEAL_PUBLIC_KEY is not set" in said[0]


def test_with_no_key_a_span_with_nothing_to_seal_is_left_as_it_is() -> None:
    tracing = Tracing()
    tracing.tracer.start_span("embeddings", attributes={"gen_ai.operation.name": "embeddings"}).end()
    assert tracing.exporter.document == tracing.original["span"]


@pytest.mark.parametrize(
    ("value", "says"),
    [
        ("not-a-key", "must start with sessionist_pk1_"),
        ("sessionist_pk1_AAAA", "must hold 32 bytes"),
        ("sessionist_pk1_" + "*" * 43, "not base64url"),
    ],
)
def test_a_key_that_cannot_be_used_is_treated_as_no_key(value: str, says: str, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        tracing = Tracing(public_key=value)
        chat_span(tracing)
    assert b"SECRET" not in tracing.exporter.wire
    assert tracing.exporter.attributes["sessionist.sealed.removed"] == "no_key"
    assert says in caplog.text


def test_a_private_key_in_place_of_the_public_key_is_refused_and_never_logged(keys: Keys, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        tracing = Tracing(public_key=keys.private_key)
        chat_span(tracing)
    assert tracing.exporter.attributes["sessionist.sealed.removed"] == "no_key"
    assert "private key" in caplog.text
    assert keys.private_key not in caplog.text and keys.private_key[15:] not in caplog.text


def test_the_key_is_read_from_the_environment(keys: Keys, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SESSIONIST_SEAL_PUBLIC_KEY", keys.public_key)
    monkeypatch.setenv("SESSIONIST_SEAL_HASH_SECRET", keys.hash_secret)
    tracing = Tracing()
    chat_span(tracing)
    assert tracing.exporter.attributes["gen_ai.conversation.id"].startswith("h1:")
    assert open_span(tracing, keys) == tracing.original


def test_a_hashing_secret_that_cannot_be_used_seals_the_conversation_id(keys: Keys, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        tracing = Tracing(public_key=keys.public_key, hash_secret="sessionist_hs1_short")
        chat_span(tracing)
    assert "gen_ai.conversation.id" not in tracing.exporter.attributes
    assert "SESSIONIST_SEAL_HASH_SECRET cannot be used" in caplog.text
    assert open_span(tracing, keys) == tracing.original


def test_a_failure_while_sealing_removes_the_content_and_does_not_raise(keys: Keys, monkeypatch: pytest.MonkeyPatch) -> None:
    tracing = Tracing(public_key=keys.public_key)

    def fail(*args: object, **kwargs: object) -> bytes:
        raise RuntimeError("no entropy")

    monkeypatch.setattr(_hpke, "seal", fail)
    chat_span(tracing)
    assert b"SECRET" not in tracing.exporter.wire
    attributes = tracing.exporter.attributes
    assert attributes["sessionist.sealed.removed"] == "error"
    assert not OWN & set(attributes)
    assert attributes["gen_ai.request.model"] == "m-1"


def test_a_public_key_that_cannot_be_sealed_to_removes_the_content() -> None:
    # 32 zero bytes: a well-formed key whose shared point is all zeros, which HPKE rejects.
    tracing = Tracing(public_key="sessionist_pk1_" + "A" * 43)
    chat_span(tracing)
    assert b"SECRET" not in tracing.exporter.wire
    assert tracing.exporter.attributes["sessionist.sealed.removed"] == "error"


def test_a_failure_while_changing_the_span_empties_it_and_does_not_raise(keys: Keys, monkeypatch: pytest.MonkeyPatch) -> None:
    tracing = Tracing(public_key=keys.public_key)

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("the SDK changed")

    monkeypatch.setattr(_sdk, "replace_span", fail)
    chat_span(tracing)
    assert b"SECRET" not in tracing.exporter.wire
    document = tracing.exporter.document
    assert attribute_map(document["attributes"]) == {"sessionist.sealed.removed": "error"}
    assert document["status"] == {"code": 2}
    assert [event["attributes"] for event in document["events"]] == [[]]
    assert [link["attributes"] for link in document["links"]] == [[]]


def test_a_second_sealer_leaves_a_sealed_span_alone(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    tracing.provider.add_span_processor(SealingSpanProcessor(public_key=keys.public_key))
    chat_span(tracing)
    assert [item["key"] for item in tracing.exporter.document["attributes"]].count("sessionist.sealed") == 1
    assert "sessionist.sealed.removed" not in tracing.exporter.attributes
    assert open_span(tracing, keys) == tracing.original


def test_a_second_sealer_does_not_hash_the_conversation_id_again(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key, hash_secret=keys.hash_secret)
    tracing.provider.add_span_processor(SealingSpanProcessor(public_key=keys.public_key, hash_secret=keys.hash_secret))
    chat_span(tracing)
    expected = "h1:" + hmac.new(keys.secret_raw, b"conv-SECRET", hashlib.sha256).hexdigest()
    assert tracing.exporter.attributes["gen_ai.conversation.id"] == expected
    assert "sessionist.sealed.removed" not in tracing.exporter.attributes
    assert open_span(tracing, keys) == tracing.original


def test_each_span_is_sealed_under_its_own_ephemeral_key(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    chat_span(tracing)
    chat_span(tracing)
    first, second = (attribute_map(document["attributes"])["sessionist.sealed"] for document in tracing.exporter.documents)
    assert first[:40] != second[:40]


def test_a_child_span_names_its_parent_in_the_bundle(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    with tracing.tracer.start_as_current_span("invoke_agent support") as parent:
        tracing.tracer.start_span("chat", attributes={"gen_ai.input.messages": MESSAGES}).end()
        parent_id = format(parent.get_span_context().span_id, "016x")
    child = tracing.exporter.documents[0]
    bundle = open_bundle(attribute_map(child["attributes"]), "span", child["traceId"], child["spanId"], keys.private_raw)
    assert bundle["span"]["parentSpanId"] == parent_id == child["parentSpanId"]
    assert "parentSpanId" not in tracing.exporter.documents[1]


# On opentelemetry-sdk 1.46 and later a span still takes changes through its own methods while
# its ending hooks run. Earlier versions refuse there, so nothing can be added after sealing.
WRITABLE_WHILE_ENDING = hasattr(Span, "_is_mutable")


class Adding(SpanProcessor):
    """Puts content on a span in its own ending hook, which runs after the sealer's when this
    processor was added after the sealer."""

    def _on_ending(self, span: object) -> None:
        span.set_attribute("app.note", "SECRET-late")  # type: ignore[attr-defined]
        span.set_attribute("gen_ai.response.model", "m-1")  # type: ignore[attr-defined]
        span.add_event("late", {"note": "SECRET-late-event", "error.type": "Late"})  # type: ignore[attr-defined]
        span.set_status(Status(StatusCode.ERROR, "SECRET-late-status"))  # type: ignore[attr-defined]

    def on_start(self, span: object, parent_context: object = None) -> None:
        pass

    def on_end(self, span: object) -> None:
        pass

    def shutdown(self) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


class Forwarding(SpanProcessor):
    """Passes on ``on_start`` and ``on_end`` and nothing else, as a wrapper written before the
    ending hook existed does."""

    def __init__(self, inner: SpanProcessor) -> None:
        self.inner = inner

    def on_start(self, span: object, parent_context: object = None) -> None:
        self.inner.on_start(span, parent_context)  # type: ignore[arg-type]

    def on_end(self, span: object) -> None:
        self.inner.on_end(span)  # type: ignore[arg-type]

    def shutdown(self) -> None:
        pass

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return True


@pytest.mark.parametrize("sealer_first", [False, True])
def test_content_a_later_processor_adds_while_the_span_is_ending_does_not_reach_the_exporter(
    keys: Keys, sealer_first: bool, caplog: pytest.LogCaptureFixture
) -> None:
    tracing = Tracing(public_key=keys.public_key, sealer_first=sealer_first)
    tracing.provider.add_span_processor(Adding())
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        chat_span(tracing)
    assert b"SECRET" not in tracing.exporter.wire
    # What was sealed still opens to the span as it stood when it was sealed.
    assert open_span(tracing, keys) == tracing.original
    if not WRITABLE_WHILE_ENDING:
        return
    outside = tracing.exporter.attributes
    # A span carries one bundle: what was added afterwards is removed and the span says so.
    assert outside["sessionist.sealed.removed"] == "error"
    assert "app.note" not in outside
    # What was added under a readable name stays.
    assert outside["gen_ai.response.model"] == "m-1"
    events = [(event["name"], attribute_map(event["attributes"])) for event in tracing.exporter.document["events"]]
    assert events == [("exception", {"exception.type": "TimeoutError"}), ("late", {"error.type": "Late"})]
    assert tracing.exporter.document["status"] == {"code": 2}
    assert sum("Add the sealer after the other span processors" in record.getMessage() for record in caplog.records) == 1


def test_added_last_the_sealer_seals_what_the_other_processors_add(keys: Keys, caplog: pytest.LogCaptureFixture) -> None:
    provider = TracerProvider(sampler=ALWAYS_ON, resource=Resource.get_empty(), shutdown_on_exit=False)
    exporter = WireSpanExporter()
    provider.add_span_processor(Adding())
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    provider.add_span_processor(SealingSpanProcessor(public_key=keys.public_key))
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        provider.get_tracer("tests").start_span("chat", attributes={"gen_ai.input.messages": MESSAGES}).end()
    assert b"SECRET" not in exporter.wire
    assert "Add the sealer after the other span processors" not in caplog.text
    if not WRITABLE_WHILE_ENDING:
        return
    document = exporter.document
    bundle = open_bundle(exporter.attributes, "span", document["traceId"], document["spanId"], keys.private_raw)
    assert attribute_map(bundle["span"]["attributes"])["app.note"] == "SECRET-late"
    assert bundle["span"]["status"] == {"code": 2, "message": "SECRET-late-status"}
    assert "sessionist.sealed.removed" not in exporter.attributes


def test_a_span_with_nothing_to_seal_is_sealed_in_full_when_a_later_processor_adds_content(keys: Keys) -> None:
    tracing = Tracing(public_key=keys.public_key)
    tracing.provider.add_span_processor(Adding())
    tracing.tracer.start_span("plain", attributes={"gen_ai.request.model": "m-1"}).end()
    assert b"SECRET" not in tracing.exporter.wire
    if not WRITABLE_WHILE_ENDING:
        return
    bundle = open_span(tracing, keys)
    # The first thing added was sealed, with the span as it then stood.
    assert attribute_map(bundle["span"]["attributes"]) == {"gen_ai.request.model": "m-1", "app.note": "SECRET-late"}


def test_a_later_processor_that_sets_an_attribute_is_not_made_to_fail(keys: Keys, caplog: pytest.LogCaptureFixture) -> None:
    # The sealer replaces the span's attributes. A processor that runs afterwards must still be
    # able to call set_attribute without an error from the SDK.
    tracing = Tracing(public_key=keys.public_key)
    tracing.provider.add_span_processor(Adding())
    with caplog.at_level(logging.ERROR, logger="opentelemetry.sdk.trace"):
        chat_span(tracing)
    assert "Exception while calling _on_ending" not in caplog.text


def test_a_sealer_the_ending_hook_never_reaches_seals_in_on_end_and_says_so(keys: Keys, caplog: pytest.LogCaptureFixture) -> None:
    provider = TracerProvider(sampler=ALWAYS_ON, resource=Resource.get_empty(), shutdown_on_exit=False)
    exporter = WireSpanExporter()
    provider.add_span_processor(Forwarding(SealingSpanProcessor(public_key=keys.public_key)))
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    with caplog.at_level(logging.ERROR, logger="sessionist.seal"):
        span = provider.get_tracer("tests").start_span("chat", attributes={"gen_ai.request.model": "m-1", "gen_ai.input.messages": MESSAGES})
        span.add_event("exception", {"exception.message": "SECRET-event"})
        span.set_status(Status(StatusCode.ERROR, "SECRET-status"))
        span.end()
    assert b"SECRET" not in exporter.wire
    document = exporter.document
    bundle = open_bundle(exporter.attributes, "span", document["traceId"], document["spanId"], keys.private_raw)
    assert attribute_map(bundle["span"]["attributes"])["gen_ai.input.messages"] == MESSAGES
    assert bundle["span"]["status"] == {"code": 2, "message": "SECRET-status"}
    assert exporter.attributes["gen_ai.request.model"] == "m-1"
    assert "did not call sessionist.seal while a span was ending" in caplog.text
    assert "SECRET" not in caplog.text


def test_on_end_does_nothing_for_a_span_sealed_while_ending(keys: Keys, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch) -> None:
    tracing = Tracing(public_key=keys.public_key, sealer_first=True)
    calls: list[object] = []
    real = _sdk.replace_span
    monkeypatch.setattr(_sdk, "replace_span", lambda *args, **kwargs: (calls.append(args[0]), real(*args, **kwargs))[1])
    with caplog.at_level(logging.WARNING, logger="sessionist.seal"):
        chat_span(tracing)
    assert len(calls) == 1
    assert caplog.text == ""

# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""The parts of the format that need no provider: keys, the readable rule, the bundle's encoding."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re

import pytest
from conftest import PACKAGE, REPOSITORY
from opener import Keys
from opentelemetry.exporter.otlp.proto.common._internal import _encode_attributes

from sessionist.seal import _bundle, _keys, _readable

LISTS = _readable.load()


def test_the_packages_copy_of_the_readable_list_is_the_formats() -> None:
    assert (PACKAGE / "seal" / "readable.json").read_bytes() == (REPOSITORY / "format" / "readable.json").read_bytes()


def test_the_readable_list_is_sorted_and_names_nothing_twice() -> None:
    data = json.loads((REPOSITORY / "format" / "readable.json").read_text("utf-8"))
    names = data["readable"] + data["hashed"] + data["sealed"]
    assert len(names) == len(set(names))
    for part in ("readable", "hashed", "sealed"):
        assert data[part] == sorted(data[part])
    assert data["hashed"] == ["gen_ai.conversation.id"]
    assert data["limits"] == {"string_bytes": 256, "array_items": 16}


def test_key_text_forms(keys: Keys) -> None:
    assert _keys.parse_public_key(keys.public_key) == keys.public_raw
    assert _keys.parse_public_key("  " + keys.public_key + "\n") == keys.public_raw
    assert _keys.parse_hash_secret(keys.hash_secret) == keys.secret_raw
    assert re.fullmatch(r"sessionist_pk1_[A-Za-z0-9_-]{43}", keys.public_key)
    assert _keys.key_id(keys.public_raw) == hashlib.sha256(keys.public_raw).hexdigest()[:16]


@pytest.mark.parametrize(
    "text",
    ["", "sessionist_pk1_", "sessionist_pk1_AAAA", "sessionist_pk2_" + "A" * 43, "sessionist_pk1_" + "A" * 42 + "=", "sessionist_pk1_" + "A" * 44, "A" * 43],
)
def test_a_malformed_public_key_is_refused(text: str) -> None:
    with pytest.raises(_keys.KeyFormatError):
        _keys.parse_public_key(text)


def test_a_key_of_the_wrong_kind_is_refused(keys: Keys) -> None:
    with pytest.raises(_keys.KeyFormatError, match="private key"):
        _keys.parse_public_key(keys.private_key)
    with pytest.raises(_keys.KeyFormatError, match="private key"):
        _keys.parse_hash_secret(keys.private_key)
    with pytest.raises(_keys.KeyFormatError):
        _keys.parse_public_key(keys.hash_secret)
    with pytest.raises(_keys.KeyFormatError):
        _keys.parse_hash_secret(keys.public_key)


@pytest.mark.parametrize(
    ("value", "readable"),
    [
        (7, True),
        (0.25, True),
        (True, True),
        ("", True),
        ("a" * 256, True),
        ("a" * 257, False),
        ("é" * 128, True),
        ("é" * 129, False),
        (("a", 1, 2.5, False), True),
        (tuple(range(16)), True),
        (tuple(range(17)), False),
        (("a" * 257,), False),
        ((("nested",),), False),
        (b"bytes", False),
        ({"a": 1}, False),
        (None, False),
    ],
)
def test_limits_on_a_readable_value(value: object, readable: bool) -> None:
    kept, changed = LISTS.decide({"gen_ai.request.model": value}, None)
    assert (kept == {"gen_ai.request.model": value}) is readable
    assert changed is not readable


def test_names_decide_what_is_kept() -> None:
    kept, changed = LISTS.decide(
        {
            "gen_ai.request.model": "m-1",
            "server.address": "llm.internal",
            "server.port": 443,
            "gen_ai.memory.store.id": "user-42",
            "gen_ai.skill.resource.name": "references/policy.md",
            "gen_ai.input.messages": "[]",
            "anything.else": 1,
            "sessionist.sealed.removed": "no_key",
        },
        None,
    )
    assert kept == {"gen_ai.request.model": "m-1", "server.port": 443, "gen_ai.skill.resource.name": "references/policy.md", "sessionist.sealed.removed": "no_key"}
    assert changed
    assert LISTS.decide({"gen_ai.request.model": "m-1"}, None) == ({"gen_ai.request.model": "m-1"}, False)
    assert LISTS.decide(None, None) == ({}, False)


VALUES = {
    "string": "héllo 你好",
    "empty": "",
    "true": True,
    "false": False,
    "int": 42,
    "negative": -7,
    "big": 2**63 - 1,
    "float": 0.5,
    "whole_float": 3.0,
    "strings": ("a", "b"),
    "ints": (1, 2),
    "mixed": (1, "a", True, 2.5),
    "empty_list": (),
    "bytes": b"\x00\xff",
    "map": {"k": "v", "n": {"deep": 1}},
    "none": None,
}


def kind_of(value: dict) -> str:
    return next(iter(value), "none")


def test_values_are_typed_as_this_sdks_exporter_types_them() -> None:
    ours = {item["key"]: item["value"] for item in _bundle.attributes(VALUES)}
    try:  # before 1.45 the exporter keeps a null only where it is told to, as it is for log records
        encoded = _encode_attributes(VALUES, allow_null=True)
    except TypeError:
        encoded = _encode_attributes(VALUES)
    theirs = {item.key: item.value for item in encoded}
    names = {"string_value": "stringValue", "bool_value": "boolValue", "int_value": "intValue", "double_value": "doubleValue"}
    names.update({"array_value": "arrayValue", "kvlist_value": "kvlistValue", "bytes_value": "bytesValue", None: "none"})
    assert set(ours) == set(theirs)
    for key, value in theirs.items():
        assert kind_of(ours[key]) == names[value.WhichOneof("value")], key
    assert ours["int"] == {"intValue": "42"}
    assert ours["big"] == {"intValue": "9223372036854775807"}
    assert ours["whole_float"] == {"doubleValue": 3.0}
    assert ours["true"] == {"boolValue": True}
    assert ours["bytes"] == {"bytesValue": base64.b64encode(b"\x00\xff").decode()}
    assert ours["mixed"] == {"arrayValue": {"values": [{"intValue": "1"}, {"stringValue": "a"}, {"boolValue": True}, {"doubleValue": 2.5}]}}
    assert ours["map"] == {
        "kvlistValue": {"values": [{"key": "k", "value": {"stringValue": "v"}}, {"key": "n", "value": {"kvlistValue": {"values": [{"key": "deep", "value": {"intValue": "1"}}]}}}]}
    }
    assert ours["none"] == {}


def test_doubles_that_are_not_finite_are_written_as_strings() -> None:
    document = {"v": 1, "values": _bundle.attributes({"nan": math.nan, "up": math.inf, "down": -math.inf})}
    text = _bundle.to_bytes(document).decode("utf-8")
    assert json.loads(text)["values"] == [
        {"key": "nan", "value": {"doubleValue": "NaN"}},
        {"key": "up", "value": {"doubleValue": "Infinity"}},
        {"key": "down", "value": {"doubleValue": "-Infinity"}},
    ]


def test_a_value_otlp_cannot_carry_is_left_out_as_the_exporter_leaves_it_out() -> None:
    assert _bundle.attributes({"too_big": 2**63, "object": object(), "fine": 1}) == [{"key": "fine", "value": {"intValue": "1"}}]


def test_the_bundle_is_utf8_json_and_survives_a_lone_surrogate() -> None:
    assert _bundle.to_bytes({"text": "你好"}) == '{"text":"你好"}'.encode("utf-8")
    lone = _bundle.to_bytes({"text": "bad \ud800 half"})
    assert json.loads(lone.decode("ascii")) == {"text": "bad \ud800 half"}


def test_info_strings() -> None:
    assert _bundle.span_info(0x5B8EFFF798038103D269B633813FC60C, 0xEEE19B7EC3C1B174) == b"sessionist.sealed/1 span 5b8efff798038103d269b633813fc60c eee19b7ec3c1b174"
    assert _bundle.log_info(0, 0) == b"sessionist.sealed/1 log 00000000000000000000000000000000 0000000000000000"
    assert _bundle.log_info(1, 2) == b"sessionist.sealed/1 log 00000000000000000000000000000001 0000000000000002"

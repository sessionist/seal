# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""Every sample file under format/samples, whichever language wrote it, opens with the test key
to the bundle the file states."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import pytest
from conftest import REPOSITORY
from helpers import attribute_map
from opener import open_bundle, raw_form

from sessionist.seal import _readable

SAMPLES = REPOSITORY / "format" / "samples"
KEYS = json.loads((SAMPLES / "test-keys.json").read_text("utf-8"))
PRIVATE = raw_form("sessionist_sk1_", KEYS["private_key"])
PUBLIC = raw_form("sessionist_pk1_", KEYS["public_key"])
SECRET = raw_form("sessionist_hs1_", KEYS["hash_secret"])
LISTS = _readable.load()
FILES = sorted(SAMPLES.glob("*/*.json"))


def load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text("utf-8"))


def attribute_sets(sealed: dict[str, Any]) -> list[dict[str, Any]]:
    sets = [attribute_map(sealed["attributes"])]
    sets += [attribute_map(item["attributes"]) for item in sealed.get("events", []) + sealed.get("links", [])]
    return sets


def test_there_are_samples_and_the_test_key_id_is_right() -> None:
    assert len(FILES) >= 5
    assert KEYS["key_id"] == hashlib.sha256(PUBLIC).hexdigest()[:16]


@pytest.mark.parametrize("path", FILES, ids=lambda path: f"{path.parent.name}/{path.name}")
def test_nothing_outside_the_bundle_is_content(path: Path) -> None:
    sample = load(path)
    assert sample["format"] == 1
    sealed = sample["sealed"]
    assert "body" not in sealed and "message" not in sealed.get("status", {})
    for attributes in attribute_sets(sealed):
        for name, value in attributes.items():
            if name in _readable.OWN_NAMES:
                continue
            if name in LISTS.hashed:
                assert isinstance(value, str) and value.startswith("h1:")
                continue
            assert name in LISTS.readable, name
            assert LISTS.within_limits(tuple(value) if isinstance(value, list) else value), name


@pytest.mark.parametrize("path", [p for p in FILES if load(p)["bundle"] is not None], ids=lambda path: f"{path.parent.name}/{path.name}")
def test_a_sample_opens_to_its_bundle(path: Path) -> None:
    sample = load(path)
    sealed, kind = sample["sealed"], sample["kind"]
    outside = attribute_map(sealed["attributes"])
    assert outside["sessionist.sealed.key"] == KEYS["key_id"]
    trace_id = sealed.get("traceId") or "0" * 32
    span_id = sealed.get("spanId") or "0" * 16
    bundle = open_bundle(outside, kind, trace_id, span_id, PRIVATE)
    assert bundle == sample["bundle"]
    member = bundle["span" if kind == "span" else "logRecord"]
    assert member.get("traceId") == sealed.get("traceId") and member.get("spanId") == sealed.get("spanId")
    inside = attribute_map(member["attributes"])
    for name, value in outside.items():
        if name in _readable.OWN_NAMES:
            continue
        if name in LISTS.hashed:
            assert value == "h1:" + hmac.new(SECRET, inside[name].encode("utf-8"), hashlib.sha256).hexdigest()
        else:
            assert inside[name] == value


@pytest.mark.parametrize("path", [p for p in FILES if load(p)["bundle"] is None], ids=lambda path: f"{path.parent.name}/{path.name}")
def test_a_sample_of_removed_content_carries_no_bundle(path: Path) -> None:
    outside = attribute_map(load(path)["sealed"]["attributes"])
    assert outside["sessionist.sealed.removed"] in ("no_key", "error")
    assert "sessionist.sealed" not in outside


SHARED = sorted({p.name for p in FILES if p.parent.name == "python"} & {p.name for p in FILES if p.parent.name == "js"})
RANDOM = ("sessionist.sealed", "sessionist.sealed.bytes")


def outside(sample: dict[str, Any]) -> dict[str, Any]:
    """The sealed form without the two attributes that differ on every sealing."""
    sealed = dict(sample["sealed"])
    sealed["attributes"] = [item for item in sealed["attributes"] if item["key"] not in RANDOM]
    return sealed


@pytest.mark.parametrize("name", SHARED)
def test_both_languages_seal_the_same_input_the_same_way(name: str) -> None:
    python, javascript = load(SAMPLES / "python" / name), load(SAMPLES / "js" / name)
    assert python["bundle"] == javascript["bundle"]
    assert outside(python) == outside(javascript)


def test_both_languages_have_the_same_samples() -> None:
    assert len(SHARED) == 5

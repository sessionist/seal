# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""Rules of the repository that can be checked by reading the package's source."""

from __future__ import annotations

import re

from conftest import PACKAGE

from sessionist.seal import _sdk

SOURCES = sorted(PACKAGE.rglob("*.py"))
HEADER = "# SPDX-License-Identifier: MIT\n# Copyright (c) 2026 Sessionist\n"


def test_there_are_sources() -> None:
    assert len(SOURCES) >= 8


def test_every_source_file_starts_with_the_licence_header() -> None:
    for path in SOURCES:
        assert path.read_text("utf-8").startswith(HEADER), path.name


def test_the_package_has_no_code_that_opens_and_no_private_key() -> None:
    for path in SOURCES:
        text = path.read_text("utf-8")
        for word in ("decrypt", "PrivateKey", "private_bytes", "from_private"):
            assert word not in text, f"{path.name} mentions {word}"


def test_the_package_makes_no_network_request() -> None:
    imports = re.compile(r"^\s*(?:import|from)\s+(socket|urllib|http|requests|httpx|aiohttp|ssl|ftplib|smtplib)\b", re.MULTILINE)
    for path in SOURCES:
        assert not imports.search(path.read_text("utf-8")), path.name


def test_the_sdks_private_names_are_used_in_one_module() -> None:
    private = re.compile(r"\._(attributes|status|events|links|dq|lock|multi_log_record_processor|log_record_processors|extended_attributes)\b")
    for path in SOURCES:
        if path.name != "_sdk.py":
            assert not private.search(path.read_text("utf-8")), path.name
    used = set(private.findall((PACKAGE / "seal" / "_sdk.py").read_text("utf-8")))
    listed = {name.rsplit("._", 1)[1] for name in _sdk.PRIVATE_NAMES if "._" in name}
    assert used <= listed, used - listed


def test_the_tested_sdk_versions_are_stated_where_a_reader_looks() -> None:
    readme = (PACKAGE.parents[1] / "README.md").read_text("utf-8")
    for version in _sdk.TESTED_SDK_VERSIONS:
        assert version in readme

# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from opener import Keys  # noqa: E402

from sessionist.seal import _sealer  # noqa: E402

REPOSITORY = Path(__file__).resolve().parents[2]
PACKAGE = REPOSITORY / "python" / "src" / "sessionist"


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test reads a key from the machine it runs on, and each starts with nothing said."""
    monkeypatch.delenv("SESSIONIST_SEAL_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("SESSIONIST_SEAL_HASH_SECRET", raising=False)
    monkeypatch.setattr(_sealer, "_said", set())


@pytest.fixture
def keys() -> Keys:
    return Keys()

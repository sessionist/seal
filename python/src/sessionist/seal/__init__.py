# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Sessionist

"""Seals the content of OpenTelemetry spans and log records to a public key, inside the agent's
process, before any exporter sees them.

    from sessionist.seal import install

    install()  # after the tracer provider is set up

The format is defined in https://github.com/sessionist/seal/blob/main/format/README.md.
"""

from importlib.metadata import PackageNotFoundError, version

from ._processors import SealingLogRecordProcessor, SealingSpanProcessor, install
from ._selftest import SelfTestError

try:
    __version__ = version("sessionist")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "0+unknown"

__all__ = ["SealingLogRecordProcessor", "SealingSpanProcessor", "SelfTestError", "__version__", "install"]

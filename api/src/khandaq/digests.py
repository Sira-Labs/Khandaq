"""Content-digest format for adapter images (spec 058).

Kept dependency-free on purpose: both ``khandaq.settings`` and ``khandaq.adapters.manifest``
validate digests, and ``khandaq.adapters`` imports ``khandaq.settings`` (via ``runner``), so a
digest helper living in the adapters package would make ``khandaq.settings`` import the
adapters package while settings is still only half-initialised (a circular import).
"""

from __future__ import annotations

import re

# A content digest an image may be pinned to (spec 058): sha256 of its manifest, lowercase hex.
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def valid_digest(value: object) -> bool:
    """True for a ``sha256:`` digest of exactly 64 lowercase hex digits (spec 058)."""
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None

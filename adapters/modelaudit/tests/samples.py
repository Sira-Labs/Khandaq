"""Synthetic, inert model files for the ModelAudit adapter's tests (spec 040).

A scanner has to be shown something it flags. These samples name ``builtins.getattr``, which
ModelAudit (like ModelScan) reports as dangerous, applied to a string: unpickled, it would look
up ``str.upper`` and do nothing else. Nothing here is ever unpickled by the tests, the wrapper
or ModelAudit.
"""

from __future__ import annotations

import io
import pickle
import zipfile


class Flagged:
    """Pickles as a call to ``getattr("synthetic", "upper")``."""

    def __reduce__(self):
        return (getattr, ("synthetic", "upper"))


def flagged_pickle() -> bytes:
    return pickle.dumps({"weights": [0.1, 0.2], "hook": Flagged()}, protocol=4)


def clean_pickle() -> bytes:
    return pickle.dumps({"weights": [0.1, 0.2]}, protocol=4)


def archive(members: dict[str, bytes]) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as out:
        for name, content in members.items():
            out.writestr(name, content)
    return data.getvalue()


def flagged_archive() -> bytes:
    """Shaped like a PyTorch checkpoint: one pickle the scanner reads, one data member."""
    return archive({"archive/data.pkl": flagged_pickle(), "archive/data/0": b"\x00" * 16})


def clean_archive() -> bytes:
    return archive({"archive/data.pkl": clean_pickle(), "archive/version": b"3\n"})

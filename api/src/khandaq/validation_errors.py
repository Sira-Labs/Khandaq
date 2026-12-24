"""A 422 that can always be sent (spec 060, PR #135 review).

FastAPI answers a request that fails validation with the errors pydantic collected, and each
error repeats the rejected input. JSON can carry an unpaired surrogate (``"\\ud800"``), a string
that cannot be encoded as UTF-8: with the default handler such a request ended in a 500 while
the 422 was being written. This handler answers the same body as the default one, with every
unpaired surrogate replaced by U+FFFD, so a malformed request is always told it is malformed.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

_SURROGATE = re.compile("[\\ud800-\\udfff]")


def encodable(value: Any) -> Any:
    """``value`` with every unpaired surrogate in its strings (keys too) replaced by U+FFFD."""
    if isinstance(value, str):
        return _SURROGATE.sub("\N{REPLACEMENT CHARACTER}", value)
    if isinstance(value, dict):
        return {encodable(key): encodable(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [encodable(item) for item in value]
    return value


async def _answer(_: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422, content={"detail": encodable(jsonable_encoder(exc.errors()))}
    )


def install(app: FastAPI) -> None:
    """Answer request-validation errors with a body that is always valid UTF-8."""
    app.add_exception_handler(RequestValidationError, _answer)  # type: ignore[arg-type]

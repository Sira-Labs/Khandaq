"""A 422 that can always be sent (spec 060, PR #135 review).

FastAPI answers a request that fails validation with the errors pydantic collected, and each
error repeats the rejected input. JSON as Python reads it can carry what a JSON response cannot:
an unpaired surrogate (``"\\ud800"``), which is not UTF-8, and a number outside the floats
(``1e400``, ``NaN``), which the response encoder refuses. With the default handler such a
request ended in a 500 while its 422 was being written. This handler answers the same body as
the default one, with every unpaired surrogate replaced by U+FFFD and every non-finite number
written as text, so a malformed request is always told it is malformed.
"""

from __future__ import annotations

import math
import re
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

_SURROGATE = re.compile("[\\ud800-\\udfff]")


def encodable(value: Any) -> Any:
    """``value`` as a JSON response can carry it: every unpaired surrogate in its strings (keys
    too) replaced by U+FFFD, every non-finite float as its text (``"inf"``, ``"nan"``)."""
    if isinstance(value, str):
        return _SURROGATE.sub("\N{REPLACEMENT CHARACTER}", value)
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {encodable(key): encodable(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [encodable(item) for item in value]
    return value


def _without_input(errors: list[Any]) -> list[dict[str, Any]]:
    """What each error is and where, without the rejected input or its context."""
    return [
        {key: encodable(error[key]) for key in ("type", "loc", "msg") if key in error}
        for error in errors
        if isinstance(error, dict)
    ]


async def _answer(_: Request, exc: RequestValidationError) -> JSONResponse:
    errors = jsonable_encoder(exc.errors())
    try:
        return JSONResponse(status_code=422, content={"detail": encodable(errors)})
    except (ValueError, TypeError):
        # Something in a rejected input still cannot be written: the answer stays a 422, and
        # says what was wrong where without repeating the input.
        return JSONResponse(status_code=422, content={"detail": _without_input(errors)})


def install(app: FastAPI) -> None:
    """Answer request-validation errors with a body that is always valid UTF-8."""
    app.add_exception_handler(RequestValidationError, _answer)  # type: ignore[arg-type]

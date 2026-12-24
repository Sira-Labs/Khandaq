"""A request-validation error is always answered with a 422 that can be sent (PR #135 review)."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from khandaq.validation_errors import encodable, install


class _Body(BaseModel):
    name: str
    count: int = 0


def _client(*, installed: bool) -> TestClient:
    app = FastAPI()
    if installed:
        install(app)

    @app.post("/thing")
    def thing(body: _Body) -> dict:
        return {"name": body.name}

    return TestClient(app, raise_server_exceptions=False)


def _post(client: TestClient, raw: bytes):
    return client.post("/thing", content=raw, headers={"Content-Type": "application/json"})


def test_strings_lose_their_unpaired_surrogates_and_nothing_else():
    assert encodable("a\ud800b") == "a\ufffdb"
    assert encodable("\udfff") == "\ufffd"
    assert encodable("plain ünïcödé \U0001f512") == "plain ünïcödé \U0001f512"  # a real pair stays
    assert encodable({"k\ud800": ["v\udc00", ("t\ud800",), 7, None, True, 1.5]}) == {
        "k\ufffd": ["v\ufffd", ["t\ufffd"], 7, None, True, 1.5]
    }


def test_a_malformed_request_with_a_surrogate_is_a_422_not_a_500():
    for raw in (b'{"name":["\\ud800"]}', b'{"count":"\\ud800"}', b'{"\\ud800":1}'):
        # The default handler cannot write its answer: this is the defect.
        assert _post(_client(installed=False), raw).status_code == 500
        r = _post(_client(installed=True), raw)
        assert r.status_code == 422
        text = r.content.decode("utf-8")
        assert "\ud800" not in text and "\ufffd" in text


def test_an_ordinary_validation_error_is_answered_as_before():
    raw = b'{"count":"many"}'
    default, ours = _post(_client(installed=False), raw), _post(_client(installed=True), raw)
    assert ours.status_code == default.status_code == 422
    assert ours.json() == default.json()
    assert {e["type"] for e in ours.json()["detail"]} == {"missing", "int_parsing"}
    assert _post(_client(installed=True), b'{"name":"ok"}').json() == {"name": "ok"}

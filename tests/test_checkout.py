import pytest
from fastapi import HTTPException
import app


class _FakeCursor:
    def __init__(self, row):
        self._row = row

    def fetchone(self):
        return self._row


class _FakeConn:
    def __init__(self, row):
        self._row = row

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, query, params=()):
        return _FakeCursor(self._row)


def test_pasarela_checkout_page_id_invalido():
    with pytest.raises(HTTPException) as exc:
        app.pasarela_checkout_page("bad/id<script>")
    assert exc.value.status_code == 400


def test_pasarela_checkout_page_no_encontrada(monkeypatch):
    monkeypatch.setattr(app, "get_db", lambda: _FakeConn(None))
    with pytest.raises(HTTPException) as exc:
        app.pasarela_checkout_page("ORD_404")
    assert exc.value.status_code == 404


def test_pasarela_checkout_page_ok_escapa_html(monkeypatch):
    row = {
        "id": "ORD_100",
        "titulo": 'Concierto <img src=x onerror=alert(1)>',
        "total": 2500,
    }
    monkeypatch.setattr(app, "get_db", lambda: _FakeConn(row))

    resp = app.pasarela_checkout_page("ORD_100")
    body = resp.body.decode("utf-8")

    assert resp.status_code == 200
    assert "25.00 US$" in body
    assert "ORD_100" in body
    assert "&lt;img" in body
    assert "<img src=x" not in body

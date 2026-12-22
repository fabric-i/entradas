import pytest
from fastapi import HTTPException
import app


def test_pasarela_checkout_page_id_invalido():
    with pytest.raises(HTTPException) as exc_info:
        app.pasarela_checkout_page("id malo!!")
    assert exc_info.value.status_code == 400


def test_pasarela_checkout_page_valida_y_no_encontrada(monkeypatch):
    class FakeConn:
        def __init__(self, row):
            self.row = row
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def execute(self, *args, **kwargs):
            return self
        def fetchone(self):
            return self.row

    # Caso 1: compra no encontrada (404)
    monkeypatch.setattr(app, "get_db", lambda: FakeConn(None))
    with pytest.raises(HTTPException) as exc_info:
        app.pasarela_checkout_page("COMPRA_404")
    assert exc_info.value.status_code == 404

    # Caso 2: compra válida (200 con HTML escapado)
    fake_row = {"id": "COMPRA_123", "titulo": "Evento <Test>", "total": 1500}
    monkeypatch.setattr(app, "get_db", lambda: FakeConn(fake_row))
    resp = app.pasarela_checkout_page("COMPRA_123")
    assert resp.status_code == 200
    assert "Evento &lt;Test&gt;" in resp.body.decode("utf-8")

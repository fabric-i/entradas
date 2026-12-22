import pytest
from fastapi import HTTPException
import app


def test_pasarela_checkout_page_id_invalido():
    with pytest.raises(HTTPException) as exc_info:
        app.pasarela_checkout_page("id malo!!")
    assert exc_info.value.status_code == 400

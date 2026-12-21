import httpx

BASE = "http://127.0.0.1:8000"

def main():
    print("=== Prueba de SEGURIDAD: Roles, Sala de espera y Webhook HMAC ===")
    with httpx.Client(base_url=BASE, timeout=10.0) as client:
        r = client.post("/api/auth/login", json={"email": "ana@entradas.local", "password": "Ana123!"})
        assert r.status_code == 200
        tok = r.json()["token"]
        h = {"Authorization": f"Bearer {tok}"}

        r_admin = client.get("/api/admin/ventas", headers=h)
        print(f"[1] Comprador -> GET /api/admin/ventas: HTTP {r_admin.status_code} (esperado 403)")
        assert r_admin.status_code == 403

        r_val = client.post("/api/validaciones", headers=h, json={"codigo": "EM-0000-0000-0000"})
        print(f"[2] Comprador -> POST /api/validaciones: HTTP {r_val.status_code} (esperado 403)")
        assert r_val.status_code == 403

        r_res = client.post("/api/reservas", headers={**h, "Idempotency-Key": "sec-test-1"}, json={
            "evento_id": "ev-final", "asiento_ids": [], "cantidad": 1, "token_admision": "token-falso"
        })
        print(f"[3] Reserva sin turno de sala -> HTTP {r_res.status_code} (esperado 403)")
        assert r_res.status_code == 403

        r_wh = client.post("/api/pagos/webhook", headers={
            "X-Webhook-Timestamp": "1700000000",
            "X-Webhook-Signature": "firma-invalida"
        }, json={"webhook_id": "wh-fake", "compra_id": "X", "estado": "APROBADO"})
        print(f"[4] Webhook con firma HMAC falsa -> HTTP {r_wh.status_code} (esperado 401)")
        assert r_wh.status_code == 401

    print("RESULTADO: PASA (Todos los controles de seguridad respondieron correctamente)")

if __name__ == "__main__":
    main()

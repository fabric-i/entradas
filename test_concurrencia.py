import concurrent.futures
import httpx
import uuid

BASE = "http://127.0.0.1:8000"

def main():
    print("=== Prueba de FIABILIDAD: Concurrencia y 0 sobreventa (Asientos) ===")
    with httpx.Client(base_url=BASE, timeout=15.0) as client:
        r = client.post("/api/auth/login", json={"email": "ana@entradas.local", "password": "Ana123!"})
        r.raise_for_status()
        token = r.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        s = client.post("/api/sala/ev-final/unirse?simular_cola=false", headers=headers).json()
        tok_sala = s["token_admision"]

        asientos = client.get("/api/eventos/ev-final/asientos").json()
        libre = next(a for a in asientos if a["estado"] == "DISPONIBLE")
        print(f"Asiento objetivo: {libre['sector']} Fila {libre['fila']} Asiento {libre['numero']} ({libre['id']})")

    def intentar_reserva(i):
        with httpx.Client(base_url=BASE, timeout=15.0) as c:
            h = {"Authorization": f"Bearer {token}", "Idempotency-Key": f"conc-{uuid.uuid4().hex}"}
            return c.post("/api/reservas", headers=h, json={
                "evento_id": "ev-final",
                "asiento_ids": [libre["id"]],
                "token_admision": tok_sala
            }).status_code

    n = 20
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        codes = list(ex.map(intentar_reserva, range(n)))

    ok = codes.count(201)
    conflict = codes.count(409)
    print(f"Solicitudes simultáneas por EL MISMO asiento: {n} -> 201 OK: {ok}, 409 Rechazadas: {conflict}")
    assert ok == 1 and conflict == n - 1, "¡ERROR: se vendió el mismo asiento más de una vez!"
    print("RESULTADO: PASA (Exactamente 1 reserva exitosa, 0 sobreventa)")

if __name__ == "__main__":
    main()

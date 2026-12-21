# Entradas Masivas — MVP v1.2 (Python 3 + FastAPI + SQLite)

Prototipo ejecutable que replica la interfaz y los flujos críticos de **Entradas Masivas** (estilo Ticketmaster) para la ejecución de pruebas de calidad (Eficiencia de rendimiento, Fiabilidad y Seguridad) bajo ISO/IEC 25010.

## Novedades v1.2
- **Cola virtual real al presionar "Comprar":** Simulación de fila tipo Ticketmaster (inicias con usuarios delante que van avanzando segundo a segundo hasta darte turno con un token HMAC firmado).
- **Mapa interactivo del recinto y selección de asientos:** Ves el escenario/cancha completo, eliges zona (Palco, Platea, Campo, Tribunas) y seleccionas asientos exactos (Filas A–E, Asientos 1–12) con estados en vivo (Disponible / Seleccionado / Ocupado).
- **Reserva atómica por asiento:** `UNIQUE` + transacción `BEGIN IMMEDIATE` en SQLite para evitar doble venta del mismo asiento.
- **Fix `get_db`:** Corregido el `COMMIT` cuando `executescript()` cierra la transacción implícitamente.

## Instalación y ejecución (Windows)
```powershell
pip install -r requirements.txt
python -m uvicorn app:app --host 127.0.0.1 --port 8000 --reload
```
Abre en tu navegador: **http://127.0.0.1:8000**

## Cuentas de prueba
| Rol | Correo | Contraseña |
| :--- | :--- | :--- |
| **Administrador** | `admin@entradas.local` | `Admin123!` |
| **Validador** | `validador@entradas.local` | `Valida123!` |
| **Comprador** | `ana@entradas.local` | `Ana123!` |
| **Comprador** | `luis@entradas.local` | `Luis123!` |

## Tarjetas de prueba (Pasarela simulada)
- `4242 4242 4242 4242` — Aprobada (webhook inmediato HMAC-SHA256)
- `4000 0000 0000 0002` — Rechazada (fondos insuficientes)
- `4000 0000 0000 9995` — Aprobada (notificación tardía ~3 s)

## Pruebas automatizadas
Con el servidor encendido en otra terminal:
```powershell
python test_concurrencia.py
python test_seguridad.py
```

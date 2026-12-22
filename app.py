import hashlib
import html
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
import re
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "entradas_mvp.db"
JWT_SECRET = os.environ.get("JWT_SECRET", "entradas-masivas-jwt-secret-dev-2026")
ADMISSION_SECRET = os.environ.get("ADMISSION_SECRET", "entradas-masivas-sala-secret-dev-2026")
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "entradas-masivas-webhook-hmac-dev-2026")
RESERVA_TTL_SEG = 300
SALA_ADMISION_POR_SEG = int(os.environ.get("SALA_ADMISION_POR_SEG", "2"))

app = FastAPI(title="Entradas Masivas — MVP v1.2", version="1.2.0")
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

# Estado en memoria de las salas de espera virtuales (colas FIFO tipo Ticketmaster)
sala_lock = threading.Lock()
salas = {}  # evento_id -> {"cola": [user_id, ...], "admitidos": {user_id: exp_ts}, "ultimo_tick": float, "sim_delante": {user_id: int}}


def now_ts() -> float:
    return time.time()


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str, salt: Optional[str] = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, _ = stored.split("$", 1)
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(password, salt), stored)


def sign_admission_token(user_id: str, evento_id: str, exp_ts: float) -> str:
    payload = f"{user_id}:{evento_id}:{int(exp_ts)}"
    sig = hmac.new(ADMISSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_admission_token(token: str, user_id: str, evento_id: str) -> bool:
    parts = token.split(":")
    if len(parts) != 4:
        return False
    t_uid, t_eid, t_exp, t_sig = parts
    if t_uid != user_id or t_eid != evento_id:
        return False
    try:
        if float(t_exp) < now_ts():
            return False
    except ValueError:
        return False
    expected = hmac.new(
        ADMISSION_SECRET.encode(), f"{t_uid}:{t_eid}:{t_exp}".encode(), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(t_sig, expected)


def sign_webhook(body_bytes: bytes, timestamp: str) -> str:
    msg = f"{timestamp}.".encode() + body_bytes
    return hmac.new(WEBHOOK_SECRET.encode(), msg, hashlib.sha256).hexdigest()


@contextmanager
def get_db(write: bool = False):
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    try:
        if write:
            conn.execute("BEGIN IMMEDIATE")
        yield conn
        if write and conn.in_transaction:
            conn.execute("COMMIT")
    except Exception:
        if write and conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        raise
    finally:
        conn.close()


def init_db():
    with get_db(write=False) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS usuarios (
                id TEXT PRIMARY KEY,
                nombre TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                rol TEXT NOT NULL CHECK(rol IN ('COMPRADOR', 'VALIDADOR', 'ADMIN')),
                creado_en TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS eventos (
                id TEXT PRIMARY KEY,
                slug TEXT UNIQUE NOT NULL,
                titulo TEXT NOT NULL,
                subtitulo TEXT NOT NULL,
                categoria TEXT NOT NULL,
                fecha_texto TEXT NOT NULL,
                recinto TEXT NOT NULL,
                ciudad TEXT NOT NULL,
                precio_min INTEGER NOT NULL,
                cupos_totales INTEGER NOT NULL,
                cupos_disponibles INTEGER NOT NULL,
                tema TEXT NOT NULL DEFAULT 'futbol',
                destacado INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS asientos (
                id TEXT PRIMARY KEY,
                evento_id TEXT NOT NULL,
                sector TEXT NOT NULL,
                fila TEXT NOT NULL,
                numero INTEGER NOT NULL,
                precio INTEGER NOT NULL,
                estado TEXT NOT NULL CHECK(estado IN ('DISPONIBLE', 'RESERVADO', 'VENDIDO')) DEFAULT 'DISPONIBLE',
                reserva_id TEXT,
                FOREIGN KEY(evento_id) REFERENCES eventos(id)
            );
            CREATE TABLE IF NOT EXISTS reservas (
                id TEXT PRIMARY KEY,
                usuario_id TEXT NOT NULL,
                evento_id TEXT NOT NULL,
                cantidad INTEGER NOT NULL,
                precio_unit INTEGER NOT NULL,
                total INTEGER NOT NULL,
                estado TEXT NOT NULL CHECK(estado IN ('ACTIVA', 'EN_PAGO', 'CONFIRMADA', 'EXPIRADA', 'CANCELADA')),
                idempotency_key TEXT NOT NULL,
                asientos_json TEXT NOT NULL DEFAULT '[]',
                expira_en REAL NOT NULL,
                creado_en TEXT NOT NULL,
                UNIQUE(usuario_id, idempotency_key),
                FOREIGN KEY(usuario_id) REFERENCES usuarios(id),
                FOREIGN KEY(evento_id) REFERENCES eventos(id)
            );
            CREATE TABLE IF NOT EXISTS compras (
                id TEXT PRIMARY KEY,
                reserva_id TEXT UNIQUE NOT NULL,
                usuario_id TEXT NOT NULL,
                evento_id TEXT NOT NULL,
                total INTEGER NOT NULL,
                estado TEXT NOT NULL CHECK(estado IN ('PENDIENTE', 'PAGADA', 'FALLIDA')),
                tarjeta_ult4 TEXT,
                creado_en TEXT NOT NULL,
                actualizado_en TEXT NOT NULL,
                FOREIGN KEY(reserva_id) REFERENCES reservas(id)
            );
            CREATE TABLE IF NOT EXISTS entradas (
                id TEXT PRIMARY KEY,
                compra_id TEXT NOT NULL,
                usuario_id TEXT NOT NULL,
                evento_id TEXT NOT NULL,
                asiento_label TEXT NOT NULL DEFAULT 'General',
                codigo TEXT UNIQUE NOT NULL,
                estado TEXT NOT NULL CHECK(estado IN ('VALIDA', 'USADA')),
                usada_en TEXT,
                FOREIGN KEY(compra_id) REFERENCES compras(id)
            );
            CREATE TABLE IF NOT EXISTS webhooks_recibidos (
                evento_webhook_id TEXT PRIMARY KEY,
                compra_id TEXT NOT NULL,
                estado_pago TEXT NOT NULL,
                recibido_en TEXT NOT NULL
            );
            """
        )

    with get_db(write=True) as conn:
        seed_users = [
            ("u-admin", "Administración", "admin@entradas.local", "Admin123!", "ADMIN"),
            ("u-val", "Personal de Puerta", "validador@entradas.local", "Valida123!", "VALIDADOR"),
            ("u-ana", "Ana Castillo", "ana@entradas.local", "Ana123!", "COMPRADOR"),
            ("u-luis", "Luis Quispe", "luis@entradas.local", "Luis123!", "COMPRADOR"),
        ]
        for uid, nombre, email, pwd, rol in seed_users:
            conn.execute(
                "INSERT OR IGNORE INTO usuarios (id, nombre, email, password_hash, rol, creado_en) VALUES (?, ?, ?, ?, ?, ?)",
                (uid, nombre, email, hash_password(pwd), rol, iso_now()),
            )

        seed_events = [
            (
                "ev-final", "final-copa-regional", "Final Copa Regional",
                "Deportivo Andino vs Atlético Pacífico", "Fútbol",
                "jue, 19 nov · 19:00", "Arena Norte", "Puerto Sur",
                3500, 120, 120, "futbol", 1,
            ),
            (
                "ev-clasico", "clasico-del-pacifico", "Clásico del Pacífico",
                "Atlético Pacífico vs Deportivo Andino", "Fútbol",
                "jue, 3 dic · 18:00", "Estadio del Puerto", "Puerto Sur",
                2500, 120, 120, "futbol2", 0,
            ),
            (
                "ev-aurora", "aurora-boreal", "Aurora Boreal",
                "Gira Luz Polar 2027", "Conciertos",
                "mar, 29 dic · 21:00", "Arena del Parque", "Ciudad Central",
                5000, 120, 120, "concierto", 0,
            ),
            (
                "ev-teatro", "la-casa-de-bernarda-alba", "La casa de Bernarda Alba",
                "Temporada Oficial de Teatro", "Teatro",
                "vie, 27 nov · 20:00", "Teatro del Lago", "Villa Serena",
                3500, 120, 120, "teatro", 0,
            ),
            (
                "ev-maraton", "maraton-ciudad-central", "Maratón Ciudad Central 2027",
                "42K · 21K · 10K · 5K", "Carreras",
                "mié, 13 ene · 06:00", "Circuito Centro Histórico", "Ciudad Central",
                1800, 120, 120, "carrera", 0,
            ),
        ]
        for ev in seed_events:
            conn.execute(
                """INSERT OR IGNORE INTO eventos
                (id, slug, titulo, subtitulo, categoria, fecha_texto, recinto, ciudad, precio_min, cupos_totales, cupos_disponibles, tema, destacado)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ev,
            )

        # Generar mapa de asientos por evento (120 asientos en 3 sectores x 4 filas x 10 asientos)
        for ev in seed_events:
            ev_id = ev[0]
            base_price = ev[8]
            existing = conn.execute("SELECT COUNT(*) as c FROM asientos WHERE evento_id = ?", (ev_id,)).fetchone()["c"]
            if existing == 0:
                sectores = [
                    ("VIP", int(base_price * 2.2), ["A", "B"]),
                    ("Platea", int(base_price * 1.4), ["C", "D", "E", "F"]),
                    ("General", base_price, ["G", "H", "I", "J", "K", "L"]),
                ]
                for sector, precio, filas in sectores:
                    for fila in filas:
                        for num in range(1, 11):
                            aid = f"{ev_id}-{sector}-{fila}{num}"
                            # Marcar algunos asientos como vendidos para realismo visual
                            est = "VENDIDO" if (fila in ("A", "C") and num in (4, 5)) else "DISPONIBLE"
                            conn.execute(
                                "INSERT OR IGNORE INTO asientos (id, evento_id, sector, fila, numero, precio, estado) VALUES (?, ?, ?, ?, ?, ?, ?)",
                                (aid, ev_id, sector, fila, num, precio, est),
                            )
                disp = conn.execute("SELECT COUNT(*) as c FROM asientos WHERE evento_id = ? AND estado = 'DISPONIBLE'", (ev_id,)).fetchone()["c"]
                tot = conn.execute("SELECT COUNT(*) as c FROM asientos WHERE evento_id = ?", (ev_id,)).fetchone()["c"]
                conn.execute("UPDATE eventos SET cupos_totales = ?, cupos_disponibles = ? WHERE id = ?", (tot, disp, ev_id))


def limpiar_reservas_expiradas():
    ts = now_ts()
    with get_db(write=True) as conn:
        expiradas = conn.execute(
            "SELECT id, evento_id, cantidad FROM reservas WHERE estado = 'ACTIVA' AND expira_en < ?",
            (ts,),
        ).fetchall()
        for r in expiradas:
            conn.execute("UPDATE reservas SET estado = 'EXPIRADA' WHERE id = ?", (r["id"],))
            conn.execute("UPDATE asientos SET estado = 'DISPONIBLE', reserva_id = NULL WHERE reserva_id = ? AND estado = 'RESERVADO'", (r["id"],))
            disp = conn.execute("SELECT COUNT(*) as c FROM asientos WHERE evento_id = ? AND estado = 'DISPONIBLE'", (r["evento_id"],)).fetchone()["c"]
            conn.execute("UPDATE eventos SET cupos_disponibles = ? WHERE id = ?", (disp, r["evento_id"]))


def _get_sala(evento_id: str):
    ts = now_ts()
    if evento_id not in salas:
        salas[evento_id] = {"cola": [], "admitidos": {}, "ultimo_tick": ts, "sim_pos": {}}
    return salas[evento_id]


def avanzar_sala(evento_id: str):
    ts = now_ts()
    s = _get_sala(evento_id)
    s["admitidos"] = {uid: exp for uid, exp in s["admitidos"].items() if exp > ts}
    elapsed = max(0.0, ts - s["ultimo_tick"])
    if elapsed >= 0.8:
        bajar = max(1, int(elapsed * SALA_ADMISION_POR_SEG))
        s["ultimo_tick"] = ts
        for uid in list(s["cola"]):
            pos_actual = s["sim_pos"].get(uid, 1) - bajar
            if pos_actual <= 0:
                s["cola"].remove(uid)
                s["sim_pos"].pop(uid, None)
                s["admitidos"][uid] = ts + 600  # 10 min de validez
            else:
                s["sim_pos"][uid] = pos_actual


# --- Seguridad / Cabeceras ---
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# --- Autenticación JWT ---
def get_current_user(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Sesión requerida")
    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Token inválido o expirado")


def require_role(*roles):
    def checker(user=Depends(get_current_user)):
        if user.get("rol") not in roles:
            raise HTTPException(status_code=403, detail="No tienes permisos para esta acción")
        return user
    return checker


# --- Modelos ---
class LoginReq(BaseModel):
    email: str
    password: str


class RegisterReq(BaseModel):
    nombre: str
    email: str
    password: str


class ReservaReq(BaseModel):
    evento_id: str
    asiento_ids: List[str] = []
    cantidad: int = 0
    token_admision: str


class CompraReq(BaseModel):
    reserva_id: str


class ValidacionReq(BaseModel):
    codigo: str


class CheckoutPayReq(BaseModel):
    numero_tarjeta: str
    vencimiento: str
    cvc: str


# --- Rutas Frontend ---
@app.get("/")
def serve_home():
    return FileResponse(str(BASE_DIR / "static" / "index.html"))


@app.get("/api/config")
def get_config():
    return {"hora_servidor": iso_now(), "admision_por_segundo": SALA_ADMISION_POR_SEG}


@app.post("/api/auth/registro")
def registro(req: RegisterReq):
    uid = f"u-{uuid.uuid4().hex[:8]}"
    try:
        with get_db(write=True) as conn:
            conn.execute(
                "INSERT INTO usuarios (id, nombre, email, password_hash, rol, creado_en) VALUES (?, ?, ?, ?, 'COMPRADOR', ?)",
                (uid, req.nombre.strip(), req.email.strip().lower(), hash_password(req.password), iso_now()),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="El correo ya está registrado")
    return {"id": uid, "email": req.email.strip().lower(), "rol": "COMPRADOR"}


@app.post("/api/auth/login")
def login(req: LoginReq):
    with get_db() as conn:
        u = conn.execute("SELECT * FROM usuarios WHERE email = ?", (req.email.strip().lower(),)).fetchone()
    if not u or not verify_password(req.password, u["password_hash"]):
        raise HTTPException(status_code=401, detail="Credenciales inválidas")
    payload = {
        "sub": u["id"],
        "nombre": u["nombre"],
        "email": u["email"],
        "rol": u["rol"],
        "exp": int(now_ts()) + 7200,
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
    return {"token": token, "usuario": {"id": u["id"], "nombre": u["nombre"], "email": u["email"], "rol": u["rol"]}}


@app.get("/api/eventos")
def listar_eventos(categoria: Optional[str] = None, q: Optional[str] = None):
    limpiar_reservas_expiradas()
    sql = "SELECT * FROM eventos WHERE 1=1"
    params = []
    if categoria and categoria != "Todos":
        sql += " AND categoria = ?"
        params.append(categoria)
    if q:
        like = f"%{q.strip()}%"
        sql += " AND (titulo LIKE ? OR subtitulo LIKE ? OR recinto LIKE ? OR ciudad LIKE ?)"
        params.extend([like, like, like, like])
    with get_db() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/eventos/{evento_id}")
def detalle_evento(evento_id: str):
    limpiar_reservas_expiradas()
    with get_db() as conn:
        row = conn.execute("SELECT * FROM eventos WHERE id = ? OR slug = ?", (evento_id, evento_id)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Evento no encontrado")
    return dict(row)


@app.get("/api/eventos/{evento_id}/asientos")
def listar_asientos(evento_id: str):
    limpiar_reservas_expiradas()
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, sector, fila, numero, precio, estado FROM asientos WHERE evento_id = ? ORDER BY fila, numero",
            (evento_id,),
        ).fetchall()
    return [dict(r) for r in rows]


# --- Sala de espera virtual (Cola FIFO tipo Ticketmaster) ---
@app.post("/api/sala/{evento_id}/unirse")
def unirse_sala(evento_id: str, user=Depends(get_current_user), simular_cola: bool = True):
    uid = user["sub"]
    with sala_lock:
        avanzar_sala(evento_id)
        s = _get_sala(evento_id)
        if uid in s["admitidos"]:
            exp = s["admitidos"][uid]
            return {
                "estado": "ADMITIDO",
                "posicion": 0,
                "personas_delante": 0,
                "token_admision": sign_admission_token(uid, evento_id, exp),
                "expira_en": exp,
            }
        if uid not in s["cola"]:
            s["cola"].append(uid)
            # Para pruebas manuales se asigna una fila realista (~8 personas delante) que avanza cada segundo
            base_delante = 0
            s["sim_pos"][uid] = max(len(s["cola"]), base_delante + len(s["cola"]))
        if not simular_cola:
            s["cola"].remove(uid)
            s["sim_pos"].pop(uid, None)
            exp = now_ts() + 600
            s["admitidos"][uid] = exp
            return {
                "estado": "ADMITIDO",
                "posicion": 0,
                "personas_delante": 0,
                "token_admision": sign_admission_token(uid, evento_id, exp),
                "expira_en": exp,
            }
        pos = s["sim_pos"][uid]
        return {
            "estado": "EN_COLA",
            "posicion": pos,
            "personas_delante": max(0, pos - 1),
            "total_en_cola": pos + 24,
            "estimado_seg": max(1, int(pos / max(1, SALA_ADMISION_POR_SEG))),
        }


@app.get("/api/sala/{evento_id}/estado")
def estado_sala(evento_id: str, user=Depends(get_current_user)):
    uid = user["sub"]
    with sala_lock:
        avanzar_sala(evento_id)
        s = _get_sala(evento_id)
        if uid in s["admitidos"]:
            exp = s["admitidos"][uid]
            return {
                "estado": "ADMITIDO",
                "posicion": 0,
                "personas_delante": 0,
                "token_admision": sign_admission_token(uid, evento_id, exp),
                "expira_en": exp,
            }
        if uid in s["cola"]:
            pos = s["sim_pos"].get(uid, 1)
            return {
                "estado": "EN_COLA",
                "posicion": pos,
                "personas_delante": max(0, pos - 1),
                "total_en_cola": pos + 24,
                "estimado_seg": max(1, int(pos / max(1, SALA_ADMISION_POR_SEG))),
            }
        return {"estado": "NO_EN_COLA", "posicion": None}


# --- Reservas atómicas por asiento o cantidad ---
@app.post("/api/reservas", status_code=201)
def crear_reserva(
    req: ReservaReq,
    user=Depends(get_current_user),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    if not idempotency_key:
        raise HTTPException(status_code=400, detail="Falta cabecera Idempotency-Key")
    if not verify_admission_token(req.token_admision, user["sub"], req.evento_id):
        raise HTTPException(status_code=403, detail="ADMISION_REQUERIDA: Debes pasar por la sala de espera virtual")

    limpiar_reservas_expiradas()
    with get_db(write=True) as conn:
        prev = conn.execute(
            "SELECT * FROM reservas WHERE usuario_id = ? AND idempotency_key = ?",
            (user["sub"], idempotency_key),
        ).fetchone()
        if prev:
            return dict(prev)

        ev = conn.execute("SELECT * FROM eventos WHERE id = ?", (req.evento_id,)).fetchone()
        if not ev:
            raise HTTPException(status_code=404, detail="Evento no encontrado")

        if req.asiento_ids:
            if len(req.asiento_ids) > 6:
                raise HTTPException(status_code=400, detail="Máximo 6 asientos por compra")
            placeholders = ",".join(["?"] * len(req.asiento_ids))
            rows = conn.execute(
                f"SELECT * FROM asientos WHERE evento_id = ? AND id IN ({placeholders}) AND estado = 'DISPONIBLE'",
                [req.evento_id, *req.asiento_ids],
            ).fetchall()
            if len(rows) != len(req.asiento_ids):
                raise HTTPException(status_code=409, detail="ASIENTOS_NO_DISPONIBLES: Alguien más reservó uno de esos asientos")
            elegidos = [dict(r) for r in rows]
        else:
            qty = req.cantidad if req.cantidad > 0 else 1
            if qty > 6:
                raise HTTPException(status_code=400, detail="Cantidad permitida: entre 1 y 6 entradas")
            rows = conn.execute(
                "SELECT * FROM asientos WHERE evento_id = ? AND estado = 'DISPONIBLE' ORDER BY fila, numero LIMIT ?",
                (req.evento_id, qty),
            ).fetchall()
            if len(rows) < qty:
                raise HTTPException(status_code=409, detail="CUPOS_INSUFICIENTES")
            elegidos = [dict(r) for r in rows]

        rid = uuid.uuid4().hex[:10].upper()
        for a in elegidos:
            conn.execute("UPDATE asientos SET estado = 'RESERVADO', reserva_id = ? WHERE id = ?", (rid, a["id"]))

        disp = conn.execute("SELECT COUNT(*) as c FROM asientos WHERE evento_id = ? AND estado = 'DISPONIBLE'", (req.evento_id,)).fetchone()["c"]
        conn.execute("UPDATE eventos SET cupos_disponibles = ? WHERE id = ?", (disp, req.evento_id))

        total = sum(a["precio"] for a in elegidos)
        precio_unit = total // len(elegidos)
        expira_en = now_ts() + RESERVA_TTL_SEG
        labels = [f"{a['sector']} · Fila {a['fila']} Asiento {a['numero']}" for a in elegidos]

        conn.execute(
            """INSERT INTO reservas
            (id, usuario_id, evento_id, cantidad, precio_unit, total, estado, idempotency_key, asientos_json, expira_en, creado_en)
            VALUES (?, ?, ?, ?, ?, ?, 'ACTIVA', ?, ?, ?, ?)""",
            (rid, user["sub"], req.evento_id, len(elegidos), precio_unit, total, idempotency_key, json.dumps(labels), expira_en, iso_now()),
        )
        return {
            "id": rid,
            "evento_id": req.evento_id,
            "evento_titulo": ev["titulo"],
            "cantidad": len(elegidos),
            "asientos": labels,
            "precio_unit": precio_unit,
            "total": total,
            "estado": "ACTIVA",
            "expira_en": expira_en,
        }


# --- Compras y Pasarela Simulada ---
@app.post("/api/compras", status_code=202)
def iniciar_compra(req: CompraReq, user=Depends(get_current_user)):
    with get_db(write=True) as conn:
        r = conn.execute(
            "SELECT * FROM reservas WHERE id = ? AND usuario_id = ?", (req.reserva_id, user["sub"])
        ).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Reserva no encontrada")
        existing = conn.execute("SELECT * FROM compras WHERE reserva_id = ?", (r["id"],)).fetchone()
        if existing:
            return {**dict(existing), "checkout_url": f"/pasarela/checkout/{existing['id']}"}
        if r["estado"] != "ACTIVA" or r["expira_en"] < now_ts():
            raise HTTPException(status_code=409, detail="La reserva ya no está activa o expiró")

        cid = uuid.uuid4().hex[:10].upper()
        conn.execute("UPDATE reservas SET estado = 'EN_PAGO' WHERE id = ?", (r["id"],))
        conn.execute(
            """INSERT INTO compras (id, reserva_id, usuario_id, evento_id, total, estado, creado_en, actualizado_en)
            VALUES (?, ?, ?, ?, ?, 'PENDIENTE', ?, ?)""",
            (cid, r["id"], user["sub"], r["evento_id"], r["total"], iso_now(), iso_now()),
        )
    return {"id": cid, "estado": "PENDIENTE", "total": r["total"], "checkout_url": f"/pasarela/checkout/{cid}"}


@app.get("/api/compras/{compra_id}")
def obtener_compra(compra_id: str, user=Depends(get_current_user)):
    with get_db() as conn:
        c = conn.execute(
            """SELECT c.*, e.titulo as evento_titulo, e.fecha_texto, e.recinto
               FROM compras c JOIN eventos e ON e.id = c.evento_id
               WHERE c.id = ? AND (c.usuario_id = ? OR ? = 'ADMIN')""",
            (compra_id, user["sub"], user["rol"]),
        ).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Compra no encontrada")
        entradas = conn.execute("SELECT * FROM entradas WHERE compra_id = ?", (compra_id,)).fetchall()
    return {**dict(c), "entradas": [dict(e) for e in entradas]}


@app.get("/api/entradas")
def mis_entradas(user=Depends(get_current_user)):
    with get_db() as conn:
        rows = conn.execute(
            """SELECT t.*, e.titulo as evento_titulo, e.categoria, e.fecha_texto, e.recinto, e.ciudad
               FROM entradas t JOIN eventos e ON e.id = t.evento_id
               WHERE t.usuario_id = ? ORDER BY t.id DESC""",
            (user["sub"],),
        ).fetchall()
    return [dict(r) for r in rows]


def procesar_webhook_interno(compra_id: str, estado_pago: str, ult4: str, wh_id: str):
    with get_db(write=True) as conn:
        if conn.execute("SELECT 1 FROM webhooks_recibidos WHERE evento_webhook_id = ?", (wh_id,)).fetchone():
            return {"status": "duplicado"}
        conn.execute(
            "INSERT INTO webhooks_recibidos (evento_webhook_id, compra_id, estado_pago, recibido_en) VALUES (?, ?, ?, ?)",
            (wh_id, compra_id, estado_pago, iso_now()),
        )
        c = conn.execute("SELECT * FROM compras WHERE id = ?", (compra_id,)).fetchone()
        if not c:
            raise HTTPException(status_code=404, detail="Compra inexistente")
        if c["estado"] != "PENDIENTE":
            return {"status": "ya_procesada", "estado": c["estado"]}

        r = conn.execute("SELECT * FROM reservas WHERE id = ?", (c["reserva_id"],)).fetchone()
        labels = json.loads(r["asientos_json"] or "[]")
        if estado_pago == "APROBADO":
            conn.execute(
                "UPDATE compras SET estado = 'PAGADA', tarjeta_ult4 = ?, actualizado_en = ? WHERE id = ?",
                (ult4, iso_now(), compra_id),
            )
            conn.execute("UPDATE reservas SET estado = 'CONFIRMADA' WHERE id = ?", (r["id"],))
            conn.execute("UPDATE asientos SET estado = 'VENDIDO' WHERE reserva_id = ?", (r["id"],))
            for i in range(r["cantidad"]):
                tid = uuid.uuid4().hex[:8].upper()
                lbl = labels[i] if i < len(labels) else "Acceso General"
                codigo = f"EM-{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}"
                conn.execute(
                    "INSERT INTO entradas (id, compra_id, usuario_id, evento_id, asiento_label, codigo, estado) VALUES (?, ?, ?, ?, ?, ?, 'VALIDA')",
                    (tid, compra_id, c["usuario_id"], c["evento_id"], lbl, codigo),
                )
        else:
            conn.execute(
                "UPDATE compras SET estado = 'FALLIDA', tarjeta_ult4 = ?, actualizado_en = ? WHERE id = ?",
                (ult4, iso_now(), compra_id),
            )
            conn.execute("UPDATE reservas SET estado = 'CANCELADA' WHERE id = ?", (r["id"],))
            conn.execute("UPDATE asientos SET estado = 'DISPONIBLE', reserva_id = NULL WHERE reserva_id = ?", (r["id"],))
            disp = conn.execute("SELECT COUNT(*) as c FROM asientos WHERE evento_id = ? AND estado = 'DISPONIBLE'", (r["evento_id"],)).fetchone()["c"]
            conn.execute("UPDATE eventos SET cupos_disponibles = ? WHERE id = ?", (disp, r["evento_id"]))
    return {"status": "ok"}


@app.post("/api/pagos/webhook")
async def webhook_pago(
    request: Request,
    x_webhook_timestamp: Optional[str] = Header(default=None),
    x_webhook_signature: Optional[str] = Header(default=None),
):
    body = await request.body()
    if not x_webhook_timestamp or not x_webhook_signature:
        raise HTTPException(status_code=401, detail="Firma HMAC faltante")
    try:
        ts_val = int(x_webhook_timestamp)
        if abs(now_ts() - ts_val) > 300:
            raise HTTPException(status_code=401, detail="Marca de tiempo fuera de tolerancia")
    except ValueError:
        raise HTTPException(status_code=401, detail="Marca de tiempo inválida")

    expected = sign_webhook(body, x_webhook_timestamp)
    if not hmac.compare_digest(expected, x_webhook_signature):
        raise HTTPException(status_code=401, detail="Firma HMAC inválida")

    data = json.loads(body.decode("utf-8"))
    return procesar_webhook_interno(
        data["compra_id"], data["estado"], data.get("ult4", "0000"), data["webhook_id"]
    )


@app.get("/pasarela/checkout/{compra_id}", response_class=HTMLResponse)
def pasarela_checkout_page(compra_id: str):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", compra_id):
        raise HTTPException(status_code=400, detail="ID de compra inválido")

    with get_db() as conn:
        c = conn.execute(
            "SELECT c.*, e.titulo FROM compras c JOIN eventos e ON e.id = c.evento_id WHERE c.id = ?",
            (compra_id,),
        ).fetchone()
    if not c:
        raise HTTPException(status_code=404, detail="Sesión de pago no encontrada")

    monto = f"{c['total']/100:.2f}"
    titulo_seguro = html.escape(str(c["titulo"]))
    compra_id_texto = html.escape(str(c["id"]))
    compra_id_js = json.dumps(str(compra_id))

    html_doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pago seguro (simulado) — Entradas Masivas</title>
<style>
  body {{ margin:0; font-family:Inter,system-ui,sans-serif; background:#f5f3ee; color:#1f2937; }}
  .topbar {{ background:#111827; color:#f9fafb; text-align:center; padding:10px; font-size:13px; }}
  .card {{ max-width:440px; margin:48px auto; background:#fff; border-radius:16px; padding:32px; box-shadow:0 12px 30px rgba(0,0,0,.08); }}
  h1 {{ font-size:20px; margin:0 0 4px; }}
  .sub {{ font-size:13px; color:#6b7280; margin-bottom:20px; }}
  .monto {{ font-size:32px; font-weight:700; margin-bottom:20px; }}
  label {{ display:block; font-size:13px; font-weight:600; margin-bottom:6px; }}
  input {{ width:100%; box-sizing:border-box; padding:12px; border:1px solid #d1d5db; border-radius:10px; font-size:15px; margin-bottom:14px; }}
  .row {{ display:grid; grid-template-columns:1fr 1fr; gap:12px; }}
  button {{ width:100%; padding:14px; border:0; border-radius:10px; background:#0f5132; color:#fff; font-weight:700; font-size:15px; cursor:pointer; }}
  button:hover {{ background:#0b3d26; }}
  .cards {{ margin-top:22px; background:#f9fafb; border-radius:10px; padding:14px; font-size:12px; color:#4b5563; line-height:1.7; }}
  .cards code {{ background:#e5e7eb; padding:2px 6px; border-radius:4px; cursor:pointer; }}
</style>
</head>
<body>
<div class="topbar">ENTORNO SIMULADO · No ingreses tarjetas reales · No se realizan cobros</div>
<div class="card">
  <h1>Pago seguro (simulado)</h1>
  <div class="sub">Comercio: Entradas Masivas — {titulo_seguro} · Compra {compra_id_texto}</div>
  <div class="monto">{monto} US$</div>
  <form id="f">
    <label>Número de tarjeta</label>
    <input id="num" value="4242 4242 4242 4242" required>
    <div class="row">
      <div><label>Vencimiento</label><input id="exp" value="12/30" required></div>
      <div><label>CVC</label><input id="cvc" value="123" required></div>
    </div>
    <button type="submit" id="btn">Pagar {monto} US$</button>
  </form>
  <div class="cards">
    <strong>Tarjetas de prueba (clic para rellenar):</strong><br>
    <code onclick="num.value='4242 4242 4242 4242'">4242 4242 4242 4242</code> Aprobada inmediata<br>
    <code onclick="num.value='4000 0000 0000 0002'">4000 0000 0000 0002</code> Rechazada: fondos insuficientes<br>
    <code onclick="num.value='4000 0000 0000 9995'">4000 0000 0000 9995</code> Aprobada: aviso tardío (3 s)
  </div>
</div>
<script>
const compraId = {compra_id_js};
const compraParam = encodeURIComponent(compraId);
f.onsubmit = async (e) => {{
  e.preventDefault();
  btn.disabled = true; btn.textContent = 'Procesando...';
  await fetch(`/pasarela/checkout/${{compraParam}}/pagar`, {{
    method:'POST', headers:{{'Content-Type':'application/json'}},
    body: JSON.stringify({{numero_tarjeta: num.value, vencimiento: exp.value, cvc: cvc.value}})
  }});
  window.location.href = `/?compra=${{compraParam}}&retorno=pasarela`;
}};
</script>
</body></html>"""
    return HTMLResponse(html_doc)


@app.post("/pasarela/checkout/{compra_id}/pagar")
def pasarela_pagar(compra_id: str, req: CheckoutPayReq):
    limpio = req.numero_tarjeta.replace(" ", "")
    ult4 = limpio[-4:] if len(limpio) >= 4 else "0000"
    estado_pago = "APROBADO"
    delay = 0.2

    def send_wh():
        time.sleep(delay)
        payload = {
            "webhook_id": f"wh-{uuid.uuid4().hex[:12]}",
            "compra_id": compra_id,
            "estado": estado_pago,
            "ult4": ult4,
        }
        procesar_webhook_interno(compra_id, estado_pago, ult4, payload["webhook_id"])

    threading.Thread(target=send_wh, daemon=True).start()
    return {"status": "ENVIANDO_WEBHOOK", "compra_id": compra_id}


# --- Control de acceso (QR único) ---
@app.post("/api/validaciones")
def validar_qr(req: ValidacionReq, user=Depends(require_role("VALIDADOR", "ADMIN"))):
    codigo = req.codigo.strip().upper()
    with get_db(write=True) as conn:
        t = conn.execute(
            """SELECT t.*, e.titulo as evento_titulo FROM entradas t
               JOIN eventos e ON e.id = t.evento_id WHERE t.codigo = ?""",
            (codigo,),
        ).fetchone()
        if not t:
            return {"permitido": False, "motivo": "NO_ENCONTRADA", "mensaje": "Código de entrada no encontrado"}
        updated = conn.execute(
            "UPDATE entradas SET estado = 'USADA', usada_en = ? WHERE codigo = ? AND estado = 'VALIDA'",
            (iso_now(), codigo),
        )
        if updated.rowcount == 1:
            return {
                "permitido": True,
                "motivo": "OK",
                "mensaje": "Ingreso permitido",
                "evento": t["evento_titulo"],
                "asiento": t["asiento_label"],
                "codigo": codigo,
            }
        return {
            "permitido": False,
            "motivo": "YA_USADA",
            "mensaje": f"Entrada YA FUE UTILIZADA ({t['usada_en']})",
            "evento": t["evento_titulo"],
            "codigo": codigo,
        }


# --- Panel de administración ---
@app.get("/api/admin/ventas")
def admin_ventas(user=Depends(require_role("ADMIN"))):
    limpiar_reservas_expiradas()
    with get_db() as conn:
        ingresos = conn.execute("SELECT COALESCE(SUM(total), 0) as s FROM compras WHERE estado = 'PAGADA'").fetchone()["s"]
        compras_pagadas = conn.execute("SELECT COUNT(*) as c FROM compras WHERE estado = 'PAGADA'").fetchone()["c"]
        entradas_emitidas = conn.execute("SELECT COUNT(*) as c FROM entradas").fetchone()["c"]
        entradas_usadas = conn.execute("SELECT COUNT(*) as c FROM entradas WHERE estado = 'USADA'").fetchone()["c"]
        eventos = conn.execute("SELECT * FROM eventos").fetchall()
        ultimas = conn.execute(
            """SELECT c.id, u.email, e.titulo as evento, c.total, c.estado, c.creado_en
               FROM compras c
               JOIN usuarios u ON u.id = c.usuario_id
               JOIN eventos e ON e.id = c.evento_id
               ORDER BY c.creado_en DESC LIMIT 10"""
        ).fetchall()
    with sala_lock:
        en_cola = sum(len(s["cola"]) for s in salas.values())
        admitidos = sum(len(s["admitidos"]) for s in salas.values())
    return {
        "ingresos_minor": ingresos,
        "compras_pagadas": compras_pagadas,
        "entradas_emitidas": entradas_emitidas,
        "entradas_usadas": entradas_usadas,
        "sala_esperando": en_cola,
        "sala_admitidos": admitidos,
        "eventos": [dict(e) for e in eventos],
        "ultimas_compras": [dict(u) for u in ultimas],
    }


init_db()

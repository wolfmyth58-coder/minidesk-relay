"""
MiniDesk - Servidor Relay (Intermediario) con FastAPI y WebSockets.

Gestiona salas dinámicas identificadas por (session_id, pin):
- Recibe frames binarios (JPEG) del Host y los reenvía al Visor.
- Recibe comandos de control, portapapeles y transferencia de archivos (JSON)
  entre Visor y Host (hasta 512 KB por mensaje).
- Incluye período de gracia de 15 s si el Host sufre un corte temporal,
  evitando desconexiones bruscas con "El equipo remoto detuvo la transmisión".
- Sirve la App Web Móvil (PWA) en `/movil` (y `/` desde navegadores).
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse

BASE_DIR = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# Configuración de logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("minidesk.relay")

# ---------------------------------------------------------------------------
# Constantes de seguridad y límites
# ---------------------------------------------------------------------------
ID_PATTERN = re.compile(r"^[A-Za-z0-9]{4,32}$")
MIN_PIN_LENGTH = 4
MAX_PIN_LENGTH = 32
AUTH_TIMEOUT_SECONDS = 10.0
SEND_TIMEOUT_SECONDS = 10.0
HOST_GRACE_SECONDS = 15.0
MAX_CONTROL_MESSAGE_BYTES = 512 * 1024  # 512 KB máx (control + chunks de archivo)
MAX_AUTH_MESSAGE_BYTES = 2 * 1024       # 2 KB máx para autenticación

# Protección contra fuerza bruta de PIN (por sala+IP y global por IP)
MAX_FAILED_ATTEMPTS = 5
MAX_GLOBAL_FAILED_PER_IP = 15
RATE_LIMIT_WINDOW_SECONDS = 30.0
MAX_TRACKED_RATE_KEYS = 200

# Códigos de cierre personalizados de WebSocket (rango 4000-4999)
WS_CLOSE_INVALID_AUTH = 4001
WS_CLOSE_BAD_REQUEST = 4002
WS_CLOSE_ROOM_BUSY = 4003
WS_CLOSE_NOT_FOUND = 4004
WS_CLOSE_REPLACED = 4009
WS_CLOSE_RATE_LIMITED = 4029


# ---------------------------------------------------------------------------
# Estructuras en memoria
# ---------------------------------------------------------------------------
@dataclass
class Room:
    """Representa una sesión remota activa entre un Host y un Visor."""

    session_id: str
    pin: str
    host: Optional[WebSocket]
    viewer: Optional[WebSocket] = None
    grace_task: Optional[asyncio.Task] = None
    created_at: float = field(default_factory=time.time)
    frames_relayed: int = 0
    commands_relayed: int = 0


rooms: dict[str, Room] = {}
failed_attempts: dict[str, deque[float]] = defaultdict(deque)


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------
def normalize_id(raw_id: str) -> str:
    return raw_id.replace(" ", "").replace("-", "").strip()


def get_client_ip(websocket: WebSocket) -> str:
    forwarded = websocket.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if websocket.client and websocket.client.host:
        return websocket.client.host
    return "unknown"


def _prune_attempts(key: str, now: float) -> deque[float]:
    attempts = failed_attempts.get(key)
    if attempts is None:
        return deque()
    while attempts and (now - attempts[0]) > RATE_LIMIT_WINDOW_SECONDS:
        attempts.popleft()
    if not attempts:
        failed_attempts.pop(key, None)
        return deque()
    return attempts


def _sweep_stale_rate_limits(now: float) -> None:
    if len(failed_attempts) <= MAX_TRACKED_RATE_KEYS:
        return
    for key in list(failed_attempts.keys()):
        _prune_attempts(key, now)


def is_rate_limited(key: str, client_ip: str = "") -> bool:
    now = time.monotonic()
    _sweep_stale_rate_limits(now)
    room_attempts = _prune_attempts(key, now)
    if len(room_attempts) >= MAX_FAILED_ATTEMPTS:
        return True
    if client_ip:
        ip_attempts = _prune_attempts(f"ip:{client_ip}", now)
        if len(ip_attempts) >= MAX_GLOBAL_FAILED_PER_IP:
            return True
    return False


def record_failed_attempt(key: str, client_ip: str = "") -> None:
    now = time.monotonic()
    failed_attempts[key].append(now)
    if client_ip:
        failed_attempts[f"ip:{client_ip}"].append(now)


def clear_failed_attempts(key: str, client_ip: str = "") -> None:
    failed_attempts.pop(key, None)
    if client_ip:
        failed_attempts.pop(f"ip:{client_ip}", None)


async def send_json_safe(ws: Optional[WebSocket], payload: dict) -> bool:
    if ws is None:
        return False
    try:
        await asyncio.wait_for(ws.send_json(payload), timeout=SEND_TIMEOUT_SECONDS)
        return True
    except Exception:
        return False


async def close_safe(ws: Optional[WebSocket], code: int = 1000, reason: str = "") -> None:
    if ws is None:
        return
    try:
        await ws.close(code=code, reason=reason[:120])
    except Exception:
        pass


async def receive_auth_pin(websocket: WebSocket) -> Optional[str]:
    try:
        raw_text = await asyncio.wait_for(
            websocket.receive_text(), timeout=AUTH_TIMEOUT_SECONDS
        )
    except (asyncio.TimeoutError, WebSocketDisconnect, Exception):
        return None

    if len(raw_text.encode("utf-8")) > MAX_AUTH_MESSAGE_BYTES:
        return None

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return None

    if not isinstance(data, dict) or data.get("type") != "auth":
        return None

    pin = str(data.get("pin", "")).strip()
    if not (MIN_PIN_LENGTH <= len(pin) <= MAX_PIN_LENGTH):
        return None
    return pin


async def _expire_room_after_grace(session_id: str, room: Room) -> None:
    """Si el Host no reconecta tras HOST_GRACE_SECONDS, cierra la sala y avisa al Visor."""
    try:
        await asyncio.sleep(HOST_GRACE_SECONDS)
    except asyncio.CancelledError:
        return

    if rooms.get(session_id) is room and room.host is None:
        del rooms[session_id]
        if room.viewer is not None:
            await send_json_safe(
                room.viewer,
                {
                    "type": "host_disconnected",
                    "message": "Se perdió la conexión con el equipo remoto.",
                },
            )
            await close_safe(room.viewer, 1000, "Host desconectado")
        logger.info("Sala=%s expirada tras gracia sin reconexión", session_id)


# ---------------------------------------------------------------------------
# Aplicación FastAPI
# ---------------------------------------------------------------------------
app = FastAPI(title="MiniDesk Relay Server", version="2.4.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)


@app.get("/")
async def root(request: Request):
    """Si se abre desde un navegador, muestra la app móvil; si es API, devuelve estado JSON."""
    accept = request.headers.get("accept", "")
    html_path = BASE_DIR / "movil.html"
    if "text/html" in accept and html_path.exists():
        return FileResponse(html_path, media_type="text/html; charset=utf-8")
    return {
        "service": "MiniDesk Relay Server",
        "status": "ok",
        "version": "2.4.0",
        "active_rooms": len(rooms),
        "mobile_url": "/movil",
    }


@app.get("/health")
async def health() -> dict:
    connected_viewers = sum(1 for r in rooms.values() if r.viewer is not None)
    return {
        "status": "ok",
        "active_rooms": len(rooms),
        "connected_viewers": connected_viewers,
    }


@app.get("/movil", response_class=HTMLResponse)
async def mobile_viewer():
    html_path = BASE_DIR / "movil.html"
    if not html_path.exists():
        return HTMLResponse("<h1>Archivo movil.html no encontrado</h1>", status_code=404)
    return FileResponse(
        html_path,
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/manifest.json")
async def pwa_manifest():
    return FileResponse(BASE_DIR / "manifest.json", media_type="application/manifest+json")


@app.get("/sw.js")
async def pwa_service_worker():
    return FileResponse(
        BASE_DIR / "sw.js",
        media_type="application/javascript",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/icon-192.png")
async def pwa_icon_192():
    return FileResponse(BASE_DIR / "icon-192.png", media_type="image/png")


@app.get("/icon-512.png")
async def pwa_icon_512():
    return FileResponse(BASE_DIR / "icon-512.png", media_type="image/png")


# ---------------------------------------------------------------------------
# WebSocket del HOST
# ---------------------------------------------------------------------------
@app.websocket("/ws/host/{raw_session_id}")
async def host_endpoint(websocket: WebSocket, raw_session_id: str) -> None:
    session_id = normalize_id(raw_session_id)
    client_ip = get_client_ip(websocket)
    await websocket.accept()

    if not ID_PATTERN.match(session_id):
        await send_json_safe(
            websocket,
            {"type": "error", "code": WS_CLOSE_BAD_REQUEST, "message": "ID inválido (4 a 32 caracteres alfanuméricos)."},
        )
        await close_safe(websocket, WS_CLOSE_BAD_REQUEST, "ID inválido")
        return

    pin = await receive_auth_pin(websocket)
    if pin is None:
        await send_json_safe(
            websocket,
            {
                "type": "error",
                "code": WS_CLOSE_INVALID_AUTH,
                "message": f"Autenticación inválida. El PIN debe tener entre {MIN_PIN_LENGTH} y {MAX_PIN_LENGTH} caracteres.",
            },
        )
        await close_safe(websocket, WS_CLOSE_INVALID_AUTH, "Autenticación inválida")
        return

    existing_room = rooms.get(session_id)
    previous_viewer: Optional[WebSocket] = None
    reconnected_from_grace = False

    if existing_room is not None:
        if not hmac.compare_digest(existing_room.pin, pin):
            await send_json_safe(
                websocket,
                {
                    "type": "error",
                    "code": WS_CLOSE_REPLACED,
                    "message": "Ese ID ya está en uso por otro equipo. Genera otro ID.",
                },
            )
            await close_safe(websocket, WS_CLOSE_REPLACED, "ID en uso")
            return

        if existing_room.grace_task is not None:
            existing_room.grace_task.cancel()
            existing_room.grace_task = None
            reconnected_from_grace = True

        previous_host = existing_room.host
        previous_viewer = existing_room.viewer
        if previous_host is not None:
            await send_json_safe(
                previous_host,
                {"type": "error", "code": WS_CLOSE_REPLACED, "message": "Sesión reemplazada por una reconexión."},
            )
            await close_safe(previous_host, WS_CLOSE_REPLACED, "Reemplazado")

    room = Room(session_id=session_id, pin=pin, host=websocket, viewer=previous_viewer)
    rooms[session_id] = room
    logger.info(
        "Host registrado en sala=%s ip=%s reconexion=%s",
        session_id,
        client_ip,
        reconnected_from_grace,
    )

    await send_json_safe(
        websocket,
        {
            "type": "ready",
            "role": "host",
            "session_id": session_id,
            "has_viewer": room.viewer is not None,
        },
    )
    if room.viewer is not None:
        await send_json_safe(websocket, {"type": "viewer_connected"})
        if reconnected_from_grace:
            await send_json_safe(
                room.viewer,
                {"type": "host_reconnected", "message": "Conectado"},
            )

    explicit_close = False
    try:
        while True:
            message = await websocket.receive()

            if message.get("type") == "websocket.disconnect":
                break

            # 1) Frame binario (JPEG) -> reenviar al Visor
            binary_data = message.get("bytes")
            if binary_data is not None:
                viewer_ws = room.viewer
                if viewer_ws is None:
                    continue
                try:
                    await asyncio.wait_for(
                        viewer_ws.send_bytes(binary_data),
                        timeout=SEND_TIMEOUT_SECONDS,
                    )
                    room.frames_relayed += 1
                except asyncio.TimeoutError:
                    # Omitir un frame lento sin cerrar de golpe al Host/Visor
                    logger.debug("Timeout enviando frame en sala=%s (se omite)", session_id)
                except Exception:
                    if room.viewer is viewer_ws:
                        room.viewer = None
                        logger.info("Visor desconectado por error en sala=%s", session_id)
                        await close_safe(viewer_ws, 1011, "Error de envío")
                        await send_json_safe(websocket, {"type": "viewer_disconnected"})
                continue

            # 2) Mensajes JSON (ping, host_closing, file_ack, clipboard_data, etc.)
            text_data = message.get("text")
            if text_data is not None:
                if len(text_data.encode("utf-8")) > MAX_CONTROL_MESSAGE_BYTES:
                    continue
                try:
                    payload = json.loads(text_data)
                except json.JSONDecodeError:
                    continue

                if isinstance(payload, dict):
                    ptype = payload.get("type")
                    if ptype == "ping":
                        await send_json_safe(websocket, {"type": "pong", "ts": payload.get("ts")})
                        continue
                    if ptype == "host_closing":
                        explicit_close = True
                        break

                viewer_ws = room.viewer
                if viewer_ws is not None:
                    ok = await send_json_safe(
                        viewer_ws,
                        payload if isinstance(payload, dict) else {"type": "raw", "data": payload},
                    )
                    if not ok and room.viewer is viewer_ws:
                        room.viewer = None
                        await send_json_safe(websocket, {"type": "viewer_disconnected"})

    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.warning("Error en host sala=%s: %s", session_id, exc)
    finally:
        if rooms.get(session_id) is room:
            if explicit_close or room.viewer is None:
                # Cierre explícito del usuario o no había visor conectado -> cerrar ya
                del rooms[session_id]
                if room.viewer is not None:
                    await send_json_safe(
                        room.viewer,
                        {
                            "type": "host_disconnected",
                            "message": "El equipo remoto detuvo la transmisión.",
                        },
                    )
                    await close_safe(room.viewer, 1000, "Host desconectado")
                logger.info(
                    "Sala=%s cerrada (frames=%d, comandos=%d)",
                    session_id,
                    room.frames_relayed,
                    room.commands_relayed,
                )
            else:
                # Corte inesperado mientras había visor: dar gracia para reconectar sin expulsar
                room.host = None
                await send_json_safe(
                    room.viewer,
                    {
                        "type": "host_reconnecting",
                        "message": "Reconectando con el equipo remoto...",
                    },
                )
                room.grace_task = asyncio.create_task(
                    _expire_room_after_grace(session_id, room)
                )
                logger.info("Sala=%s en período de gracia (%ss)", session_id, HOST_GRACE_SECONDS)


# ---------------------------------------------------------------------------
# WebSocket del VISOR
# ---------------------------------------------------------------------------
@app.websocket("/ws/viewer/{raw_session_id}")
async def viewer_endpoint(websocket: WebSocket, raw_session_id: str) -> None:
    session_id = normalize_id(raw_session_id)
    client_ip = get_client_ip(websocket)
    rate_key = f"{client_ip}:{session_id}"
    await websocket.accept()

    if not ID_PATTERN.match(session_id):
        await send_json_safe(
            websocket,
            {"type": "error", "code": WS_CLOSE_BAD_REQUEST, "message": "ID remoto inválido."},
        )
        await close_safe(websocket, WS_CLOSE_BAD_REQUEST, "ID inválido")
        return

    if is_rate_limited(rate_key, client_ip):
        await send_json_safe(
            websocket,
            {
                "type": "error",
                "code": WS_CLOSE_RATE_LIMITED,
                "message": "Demasiados intentos fallidos. Espera 30 segundos.",
            },
        )
        await close_safe(websocket, WS_CLOSE_RATE_LIMITED, "Rate limit")
        return

    pin = await receive_auth_pin(websocket)
    if pin is None:
        record_failed_attempt(rate_key, client_ip)
        await send_json_safe(
            websocket,
            {"type": "error", "code": WS_CLOSE_INVALID_AUTH, "message": "PIN inválido o tiempo de autenticación agotado."},
        )
        await close_safe(websocket, WS_CLOSE_INVALID_AUTH, "Auth inválida")
        return

    room = rooms.get(session_id)
    if room is None:
        await send_json_safe(
            websocket,
            {
                "type": "error",
                "code": WS_CLOSE_NOT_FOUND,
                "message": "ID no encontrado. Verifica que el equipo remoto haya iniciado el Host.",
            },
        )
        await close_safe(websocket, WS_CLOSE_NOT_FOUND, "Sala no encontrada")
        return

    if not hmac.compare_digest(room.pin, pin):
        record_failed_attempt(rate_key, client_ip)
        logger.warning("PIN incorrecto para sala=%s desde ip=%s", session_id, client_ip)
        await send_json_safe(
            websocket,
            {"type": "error", "code": WS_CLOSE_INVALID_AUTH, "message": "PIN incorrecto."},
        )
        await close_safe(websocket, WS_CLOSE_INVALID_AUTH, "PIN incorrecto")
        return

    if room.viewer is not None:
        await send_json_safe(
            websocket,
            {
                "type": "error",
                "code": WS_CLOSE_ROOM_BUSY,
                "message": "Ese equipo ya está siendo controlado por otro visor.",
            },
        )
        await close_safe(websocket, WS_CLOSE_ROOM_BUSY, "Sala ocupada")
        return

    clear_failed_attempts(rate_key, client_ip)
    room.viewer = websocket
    logger.info("Visor conectado a sala=%s ip=%s", session_id, client_ip)

    await send_json_safe(
        websocket,
        {"type": "ready", "role": "viewer", "session_id": session_id},
    )
    if room.host is not None:
        await send_json_safe(room.host, {"type": "viewer_connected"})
    else:
        await send_json_safe(
            websocket,
            {"type": "host_reconnecting", "message": "Reconectando con el equipo remoto..."},
        )

    try:
        while True:
            message = await websocket.receive()

            if message.get("type") == "websocket.disconnect":
                break

            text_data = message.get("text")
            if text_data is None:
                continue

            if len(text_data.encode("utf-8")) > MAX_CONTROL_MESSAGE_BYTES:
                continue

            try:
                payload = json.loads(text_data)
            except json.JSONDecodeError:
                continue

            if not isinstance(payload, dict):
                continue

            if payload.get("type") == "ping":
                await send_json_safe(websocket, {"type": "pong", "ts": payload.get("ts")})
                continue

            if rooms.get(session_id) is not room:
                break

            host_ws = room.host
            if host_ws is None:
                # Host en período de gracia reconectando: no cerrar visor
                continue

            try:
                await asyncio.wait_for(
                    host_ws.send_text(text_data),
                    timeout=SEND_TIMEOUT_SECONDS,
                )
                room.commands_relayed += 1
            except Exception:
                logger.info("Host momentáneamente no disponible en sala=%s", session_id)

    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.warning("Error en visor sala=%s: %s", session_id, exc)
    finally:
        if room.viewer is websocket:
            room.viewer = None
            logger.info("Visor salió de sala=%s ip=%s", session_id, client_ip)
            if room.host is not None:
                await send_json_safe(room.host, {"type": "viewer_disconnected"})

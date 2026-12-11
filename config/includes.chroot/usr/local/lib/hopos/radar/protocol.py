"""Protocole local entre l'interface (utilisateur) et le service (root).

Un message = un objet JSON sur une ligne, 1 Mio au plus pour une réponse, 64 Kio pour une
requête. Le socket n'est accessible qu'au groupe « sudo » (contrôle SO_PEERCRED côté service).
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path

SOCKET_PATH = Path(os.environ.get("HOPOS_RADAR_SOCKET", "/run/hopos-radar/radar.sock"))
MAX_REQUEST = 64 * 1024
MAX_RESPONSE = 32 * 1024 * 1024


class RadarError(Exception):
    """Erreur présentable à l'utilisateur."""


def encode(obj: dict) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def read_line(sock_file, limit: int) -> dict | None:
    line = sock_file.readline(limit + 1)
    if not line:
        return None
    if len(line) > limit:
        raise RadarError("message trop long")
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise RadarError("message illisible") from exc
    if not isinstance(obj, dict):
        raise RadarError("message invalide")
    return obj


def request(payload: dict, timeout: float = 10.0) -> dict:
    """Envoie une requête et renvoie la réponse (lève RadarError si le service refuse)."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(SOCKET_PATH))
    except FileNotFoundError as exc:
        raise RadarError("Le service hopOS Radar n'est pas démarré "
                         "(sudo systemctl start hopos-radar).") from exc
    except PermissionError as exc:
        raise RadarError("Accès refusé : votre compte doit appartenir au groupe « sudo ».") from exc
    except OSError as exc:
        raise RadarError(f"Service injoignable : {exc.strerror or exc}") from exc
    try:
        sock.sendall(encode(payload))
        with sock.makefile("rb") as f:
            reply = read_line(f, MAX_RESPONSE)
    except socket.timeout as exc:
        raise RadarError("Le service ne répond pas.") from exc
    finally:
        sock.close()
    if reply is None:
        raise RadarError("Réponse vide du service.")
    if not reply.get("ok"):
        raise RadarError(str(reply.get("error", "refus du service")))
    return reply


def subscribe(timeout: float | None = None):
    """Ouvre un flux d'événements ; renvoie (socket, fichier). L'appelant ferme le socket."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect(str(SOCKET_PATH))
    sock.sendall(encode({"op": "subscribe"}))
    sock.settimeout(timeout)
    return sock, sock.makefile("rb")

"""Outils partagés de l'interface : appels au service, masquage, widgets de base."""

from __future__ import annotations

import os
import re
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from .. import protocol  # noqa: E402

SEV_LABEL = {"critique": "CRITIQUE", "haute": "HAUTE", "moyenne": "MOYENNE", "faible": "FAIBLE",
             "info": "INFO", "aucune": "OK"}
def _rgb(hexa: str) -> tuple[float, float, float]:
    return tuple(int(hexa[i:i + 2], 16) / 255 for i in (1, 3, 5))


# Palette des dessins (Cairo) : mêmes valeurs que les jetons --color-* de style.css
INK = _rgb("#0E1A2B")
MUTED_RGB = _rgb("#556275")
LINE_RGB = _rgb("#D8DEE6")
BG_RGB = _rgb("#F3F5F8")
SURFACE_RGB = _rgb("#FFFFFF")
ACCENT_RGB = _rgb("#1D5FD1")
OK_RGB = _rgb("#12804F")
SEV_RGB = {"critique": _rgb("#C62F2F"), "haute": _rgb("#B4470B"), "moyenne": _rgb("#9A5B00"),
           "faible": ACCENT_RGB, "info": MUTED_RGB, "aucune": OK_RGB}
# Séries (réseaux Wi-Fi…) : bleus et verts d'abord, teintes distinctes et lisibles sur blanc
SERIES_RGB = [_rgb(h) for h in ("#1D5FD1", "#12804F", "#0B7A8C", "#6B4FC7", "#9A5B00", "#B03A7A",
                                "#3D7A1F", "#4A6FA5")]


TYPE_ICON = {
    "routeur": "network-wireless-symbolic", "reseau": "network-wired-symbolic",
    "pc_windows": "computer-symbolic", "pc_linux": "computer-symbolic", "mac": "computer-symbolic",
    "telephone": "phone-symbolic", "imprimante": "printer-symbolic", "camera": "camera-web-symbolic",
    "serveur": "network-server-symbolic", "nas": "drive-harddisk-symbolic", "tv": "video-display-symbolic",
    "iot": "applications-system-symbolic", "inconnu": "dialog-question-symbolic",
}

_PRESENTATION = Path.home() / ".config" / "hopos" / "presentation"
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")


def shown(text) -> str:
    """Masque adresses IP et MAC quand le mode présentation de hopOS est actif."""
    text = "" if text is None else str(text)
    if not _PRESENTATION.exists():
        return text
    return _MAC_RE.sub("••:••:••:••:••:••", _IP_RE.sub("•.•.•.•", text))


def call(payload: dict, on_ok, on_err=None, timeout: float = 20) -> None:
    """Requête au service dans un fil séparé ; rappels exécutés dans la boucle GTK."""
    def worker():
        try:
            reply = protocol.request(payload, timeout=timeout)
        except protocol.RadarError as exc:
            if on_err:
                # Le message est copié ici : Python efface `exc` à la sortie du bloc except
                msg = str(exc)
                GLib.idle_add(lambda: (on_err(msg), False)[1])
            return
        GLib.idle_add(lambda: (on_ok(reply), False)[1])
    threading.Thread(target=worker, daemon=True).start()


class EventStream:
    """Flux d'événements du service, reconnecté automatiquement."""

    def __init__(self, on_event, on_state):
        self.on_event, self.on_state = on_event, on_state
        self._stop = threading.Event()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop.is_set():
            sock = None
            try:
                sock, f = protocol.subscribe()
                GLib.idle_add(lambda: (self.on_state(True), False)[1])
                while not self._stop.is_set():
                    ev = protocol.read_line(f, protocol.MAX_RESPONSE)
                    if ev is None:
                        break
                    GLib.idle_add(lambda e=ev: (self.on_event(e), False)[1])
            except (OSError, protocol.RadarError):
                pass
            finally:
                if sock:
                    try:
                        sock.close()
                    except OSError:
                        pass
            GLib.idle_add(lambda: (self.on_state(False), False)[1])
            self._stop.wait(3)

    def stop(self):
        self._stop.set()


# ------------------------------------------------------------------ widgets

def label(text="", css=(), xalign=0.0, wrap=False, selectable=False, mask=True) -> Gtk.Label:
    """Libellé sûr : aucun balisage Pango interprété (les textes viennent du réseau)."""
    lbl = Gtk.Label(label=shown(text) if mask else str(text), xalign=xalign)
    lbl.set_use_markup(False)
    lbl.set_wrap(wrap)
    if wrap:
        lbl.set_wrap_mode(2)  # Pango.WrapMode.WORD_CHAR
    lbl.set_selectable(selectable)
    for c in css:
        lbl.add_css_class(c)
    return lbl


def pill(severity: str) -> Gtk.Label:
    lbl = label(SEV_LABEL.get(severity, severity.upper()), ("sev-pill", f"sev-{severity}"), xalign=0.5, mask=False)
    lbl.set_valign(Gtk.Align.CENTER)
    return lbl


def action_row(title, subtitle="", mono_subtitle=False, activatable=False) -> Adw.ActionRow:
    row = Adw.ActionRow()
    row.set_use_markup(False)
    row.set_title(shown(title))
    if subtitle:
        row.set_subtitle(shown(subtitle))
        row.set_subtitle_selectable(True)
    if mono_subtitle:
        row.add_css_class("property")
    row.set_activatable(activatable)
    return row


def finding_row(f: dict, where: str = "") -> Adw.ExpanderRow:
    row = Adw.ExpanderRow()
    row.set_use_markup(False)
    row.set_title(f["title"])
    row.set_subtitle(shown(where or f.get("port", "")))
    row.add_prefix(pill(f["severity"]))
    body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
    body.add_css_class("finding-body")
    body.append(label(f["detail"], wrap=True))
    body.append(label("Correction : " + f["fix"], ("fix",), wrap=True))
    if f.get("refs"):
        body.append(label("Références : " + ", ".join(f["refs"]), ("mono", "muted"), wrap=True, selectable=True))
    if f.get("evidence"):
        ev = label(f["evidence"], ("evidence",), wrap=True, selectable=True)
        body.append(ev)
    row.add_row(body)
    return row


def clear(container) -> None:
    child = container.get_first_child()
    while child is not None:
        nxt = child.get_next_sibling()
        container.remove(child)
        child = nxt


def human_date(iso: str | None) -> str:
    from datetime import datetime
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%d/%m/%Y %H:%M")
    except (TypeError, ValueError):
        return iso or "—"


def safe_filename(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-")[:60] or "reseau"


def write_private(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)

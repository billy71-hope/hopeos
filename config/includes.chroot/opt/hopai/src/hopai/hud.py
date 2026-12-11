"""HUD de hopAI : fenêtre GTK4 claire, centrée sur la conversation.

Interface : logo hopAI, fil de conversation, barre de saisie, et un indicateur
d'état sobre (petites barres + légende) coloré selon l'état — bleu à l'écoute,
vert en réponse, rouge en erreur. Pas de noyau rotatif.
"""

from __future__ import annotations

import math
import os
import shutil
import subprocess
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402

# --- hopOS : masquage des données sensibles en mode présentation ------------
import re as _re
from pathlib import Path as _Path

_HOPOS_CFG = _Path.home() / ".config" / "hopos"

LOGO_PATH = "/usr/share/hopos/brand/logo-hopai.png"


def shown(text: str) -> str:
    """Masque IP, MAC, e-mails et noms de domaine quand le mode présentation est actif."""
    if not (_HOPOS_CFG / "presentation").exists():
        return text
    text = _re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", "•.•.•.•", text)
    text = _re.sub(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", "••:••:••:••:••:••", text)
    text = _re.sub(r"[\w.+-]+@[\w-]+\.[\w.-]+", "•••@•••", text)
    return _re.sub(r"\b(?:[a-zA-Z0-9-]+\.)+(?:local|lan|corp|internal|com|fr|net|org|io|ci)\b", "•••.•••", text)


CSS = """
@define-color color_bg #FFFFFF;
@define-color color_line #E4E9F0;
@define-color color_ink #16222E;
@define-color color_muted #64748B;
@define-color color_blue #1D5FD1;
@define-color color_green #12935A;
@define-color color_red #E5484D;
@define-color color_user_bg #EEF4FE;
@define-color color_user_line #DBE8FB;

window.hopai { background-color: @color_bg; color: @color_ink; }

.hopai .brand { font-weight: 700; font-size: 1.25rem; color: @color_ink; }

.hopai .bubble {
  border-radius: 14px; padding: 10px 13px;
}
.hopai .bubble.user {
  background-color: @color_user_bg;
  border: 1px solid @color_user_line;
}
.hopai .bubble.hopai {
  background-color: @color_bg;
  border: 1px solid @color_line;
}
.hopai .who {
  font-family: "FiraCode Nerd Font Mono", "JetBrains Mono", monospace;
  font-size: 0.66rem; letter-spacing: 0.08em; font-weight: 600;
}
.hopai .who.user { color: @color_blue; }
.hopai .who.hopai { color: @color_green; }

.hopai .partial {
  font-family: "FiraCode Nerd Font Mono", "JetBrains Mono", monospace;
  font-size: 0.78rem; color: @color_muted;
}
.hopai .caption {
  font-family: "FiraCode Nerd Font Mono", "JetBrains Mono", monospace;
  font-size: 0.8rem; letter-spacing: 0.03em; color: @color_muted;
}
.hopai .caption.s-listening, .hopai .caption.s-thinking { color: @color_blue; }
.hopai .caption.s-speaking { color: @color_green; }
.hopai .caption.s-error { color: @color_red; }

.hopai entry {
  background-color: @color_bg; color: @color_ink; border-radius: 999px;
  border: 1px solid @color_line; padding: 8px 14px; min-height: 40px;
  transition: border-color 180ms ease, box-shadow 180ms ease;
}
.hopai entry:focus-within {
  border-color: @color_blue; box-shadow: 0 0 0 3px alpha(@color_blue, 0.14);
}

.hopai button.circular {
  background: @color_bg; color: @color_muted; border-radius: 999px;
  min-width: 42px; min-height: 42px; border: 1px solid @color_line;
  transition: color 150ms ease, border-color 150ms ease;
}
.hopai button.circular:hover { color: @color_ink; border-color: #CDD7E3; }
.hopai button.circular:focus-visible { outline: 2px solid @color_blue; outline-offset: 2px; }

.hopai button.mic {
  background-image: linear-gradient(135deg, @color_blue, @color_green);
  color: #FFFFFF; border: none; border-radius: 999px;
  min-width: 42px; min-height: 42px;
}
.hopai button.mic:hover { color: #FFFFFF; }
.hopai button.mic:focus-visible { outline: 2px solid @color_blue; outline-offset: 2px; }
"""

STATE_LABEL = {
    "idle": "En veille — dites « {wake} »",
    "listening": "À l'écoute…",
    "thinking": "Analyse…",
    "speaking": "Réponse en cours…",
    "offline": "Voix désactivée — saisie texte",
    "error": "Micro indisponible — saisie texte",
}

# Couleur RVB des barres selon l'état
STATE_RGB = {
    "idle": (0.39, 0.45, 0.54),
    "listening": (0.11, 0.37, 0.82),
    "thinking": (0.10, 0.31, 0.69),
    "speaking": (0.07, 0.58, 0.35),
    "offline": (0.39, 0.45, 0.54),
    "error": (0.90, 0.28, 0.30),
}
_ACTIVE_STATES = {"listening", "thinking", "speaking"}


class StatusBars(Gtk.DrawingArea):
    """Petit égaliseur : 5 barres colorées selon l'état, animées quand hopAI travaille."""

    _SHAPE = (0.55, 0.85, 1.0, 0.7, 0.45)

    def __init__(self):
        super().__init__()
        self.set_content_width(64)
        self.set_content_height(18)
        self.state = "idle"
        self._t0 = time.monotonic()
        self.set_draw_func(self._draw)
        self.add_tick_callback(lambda *_: (self.queue_draw(), True)[1])
        self.update_property([Gtk.AccessibleProperty.LABEL], ["Indicateur d'état de hopAI"])

    def _draw(self, _area, cr, width, height):
        r, g, b = STATE_RGB.get(self.state, STATE_RGB["idle"])
        cr.set_source_rgb(r, g, b)
        n = len(self._SHAPE)
        bw = 3.0
        gap = (width - n * bw) / (n + 1)
        t = time.monotonic() - self._t0
        active = self.state in _ACTIVE_STATES
        for i, shape in enumerate(self._SHAPE):
            x = gap + i * (bw + gap)
            if active:
                amp = 0.35 + 0.65 * (0.5 + 0.5 * math.sin(t * 6 + i * 0.9))
            else:
                amp = 0.3
            bh = max(3.0, height * amp * shape)
            cr.rectangle(x, height - bh, bw, bh)
        cr.fill()


class hopAIWindow(Gtk.ApplicationWindow):
    def __init__(self, app, on_submit, on_mic, wake_word: str, on_reset=None):
        super().__init__(application=app, title="hopAI")
        self.add_css_class("hopai")
        self.set_default_size(420, 640)
        self.wake_word = wake_word
        self.on_submit = on_submit

        provider = Gtk.CssProvider()
        provider.load_from_string(CSS)
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        for side in ("top", "bottom", "start", "end"):
            getattr(root, f"set_margin_{side}")(18)

        # En-tête : logo hopAI (ou texte si l'image manque)
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        if os.path.exists(LOGO_PATH):
            brand = Gtk.Picture.new_for_filename(LOGO_PATH)
            brand.set_content_fit(Gtk.ContentFit.CONTAIN)
            brand.set_can_shrink(True)
            brand.set_halign(Gtk.Align.START)
            brand.set_valign(Gtk.Align.CENTER)
            brand.set_size_request(58, 30)
            brand.update_property([Gtk.AccessibleProperty.LABEL], ["hopAI"])
        else:
            brand = Gtk.Label(label="hopAI", xalign=0)
            brand.add_css_class("brand")
        header.append(brand)

        # Fil de conversation (élément principal)
        self.feed = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.scroll = Gtk.ScrolledWindow(vexpand=True)
        self.scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.scroll.set_child(self.feed)

        # Transcription en direct
        self.partial = Gtk.Label(xalign=0.5, wrap=True)
        self.partial.add_css_class("partial")

        # Indicateur d'état : barres + légende
        status_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10, halign=Gtk.Align.CENTER)
        self.bars = StatusBars()
        self.bars.set_valign(Gtk.Align.CENTER)
        self.caption = Gtk.Label()
        self.caption.add_css_class("caption")
        status_row.append(self.bars)
        status_row.append(self.caption)

        # Barre de saisie
        self.entry = Gtk.Entry(hexpand=True, placeholder_text="Écrivez à hopAI…")
        self.entry.update_property([Gtk.AccessibleProperty.LABEL], ["Message pour hopAI"])
        self.entry.connect("activate", self._on_activate)

        mic = Gtk.Button(icon_name="audio-input-microphone-symbolic", tooltip_text="Parler (Super+Espace)")
        mic.add_css_class("mic")
        mic.connect("clicked", lambda *_: on_mic())
        reset = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Nouvelle conversation")
        reset.add_css_class("circular")
        if on_reset:
            reset.connect("clicked", lambda *_: on_reset())
        key = Gtk.Button(icon_name="system-users-symbolic", tooltip_text="Se connecter à Claude (abonnement)")
        key.add_css_class("circular")
        key.connect("clicked", lambda *_: self.open_login())

        bar = Gtk.Box(spacing=8)
        bar.append(self.entry)
        bar.append(mic)
        bar.append(reset)
        bar.append(key)

        for w in (header, self.scroll, self.partial, status_row, bar):
            root.append(w)
        self.set_child(root)
        self.set_state("idle")

    # ----------------------------------------------------------- affichage

    def set_state(self, state: str) -> None:
        self.bars.state = state
        self.caption.set_label(STATE_LABEL.get(state, state.upper()).format(wake=self.wake_word.upper()))
        for s in ("idle", "listening", "thinking", "speaking", "offline", "error"):
            self.caption.remove_css_class(f"s-{s}")
        self.caption.add_css_class(f"s-{state}")

    def add_message(self, who: str, text: str) -> None:
        is_user = who == "user"
        bubble = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        bubble.add_css_class("bubble")
        bubble.add_css_class("user" if is_user else "hopai")
        bubble.set_halign(Gtk.Align.END if is_user else Gtk.Align.START)
        label_who = Gtk.Label(label="VOUS" if is_user else "HOPAI", xalign=0)
        label_who.add_css_class("who")
        label_who.add_css_class("user" if is_user else "hopai")
        # Gtk.Label sans balisage : le texte est affiché littéralement (pas d'injection Pango).
        body = Gtk.Label(label=shown(text), xalign=0, wrap=True, selectable=True, use_markup=False)
        bubble.append(label_who)
        bubble.append(body)
        self.feed.append(bubble)
        GLib.idle_add(self._scroll_bottom)

    # ---------------------------------------------------- réponse en flux

    def show_partial(self, text: str):
        """Transcription en direct de ce que vous dites."""
        self.partial.set_label(f"« {shown(text)} »" if text else "")
        return False

    def start_stream(self) -> Gtk.Label:
        self.partial.set_label("")
        bubble = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        bubble.add_css_class("bubble")
        bubble.add_css_class("hopai")
        bubble.set_halign(Gtk.Align.START)
        who = Gtk.Label(label="HOPAI", xalign=0)
        who.add_css_class("who")
        who.add_css_class("hopai")
        body = Gtk.Label(label="…", xalign=0, wrap=True, selectable=True, use_markup=False)
        body._hopai_text = ""
        bubble.append(who)
        bubble.append(body)
        self.feed.append(bubble)
        GLib.idle_add(self._scroll_bottom)
        return body

    def append_stream(self, body: Gtk.Label, delta: str):
        body._hopai_text += delta
        body.set_label(shown(body._hopai_text))
        GLib.idle_add(self._scroll_bottom)
        return False

    def finish_stream(self, body: Gtk.Label, final: str):
        # Le texte final (nettoyé) remplace le flux ; en cas d'erreur sans flux, il s'affiche seul.
        body.set_label(shown(final if not body._hopai_text.strip() else body._hopai_text.strip()))
        GLib.idle_add(self._scroll_bottom)
        return False

    def _scroll_bottom(self):
        adj = self.scroll.get_vadjustment()
        adj.set_value(adj.get_upper())
        return False

    def _on_activate(self, entry):
        text = entry.get_text().strip()[:4000]
        entry.set_text("")
        if text:
            self.on_submit(text)

    # ------------------------------------------------------------- connexion

    def open_login(self) -> None:
        """Ouvre un terminal pour la connexion claude.ai (le navigateur s'ouvre ensuite)."""
        hopai = shutil.which("hopai") or shutil.which("hopai") or "hopai"
        script = f'"{hopai}" --login; echo; read -rp "Entrée pour fermer." _'
        subprocess.Popen(
            ["hopos-terminal", "--titre", "hopAI — connexion Claude", "--", "bash", "-c", script],
            stdin=subprocess.DEVNULL, start_new_session=True,
        )
        self.add_message("hopai", "Fenêtre de connexion ouverte. Connectez-vous avec votre compte Claude.")

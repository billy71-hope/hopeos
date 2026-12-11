"""Socle des applications graphiques de la console `hopos`.

Principe : l'interface ne réimplémente rien. Elle lit l'état (fichiers, `hopos --json …`) et
déclenche les actions par la console elle-même :
  - actions utilisateur : /usr/local/bin/hopos …
  - actions système     : pkexec /usr/local/sbin/hopos-gui-admin … (liste fermée, polkit)
Aucun shell n'est jamais invoqué ; les textes affichés ne sont jamais interprétés (pas de balisage).
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

from radar.gui.common import clear, label, shown  # noqa: E402,F401
from radar.gui.shell import ToolWindow, boxed_list, clamp, kpi, scrolled, section  # noqa: E402,F401
from radar.gui.shell import run as _run_app  # noqa: E402

HOPOS = "/usr/local/bin/hopos"
ADMIN = "/usr/local/sbin/hopos-gui-admin"
CSS = Path(__file__).with_name("hoposgui.css")

PKEXEC_CODES = {126: "Autorisation annulée.", 127: "Autorisation refusée."}


def run_app(app_id: str, factory) -> int:
    return _run_app(app_id, factory, extra_css=(CSS,))


def hopos(*args: str) -> list[str]:
    return [HOPOS, *args]


def admin(*args: str) -> list[str]:
    return ["pkexec", ADMIN, *args]


def _env() -> dict:
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    return env


def _last_line(text: str) -> str:
    lines = [l.strip() for l in text.strip().splitlines() if l.strip()]
    return lines[-1] if lines else ""


# ------------------------------------------------------------------ exécution asynchrone

def capture(argv: list[str], on_done, stdin_text: str | None = None, timeout: int = 120) -> None:
    """Exécute sans shell dans un fil ; on_done(code, stdout, stderr) dans la boucle GTK."""
    def worker():
        try:
            res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=_env(),
                                 input=stdin_text, stdin=None if stdin_text is not None else subprocess.DEVNULL)
            out = (res.returncode, res.stdout, res.stderr)
        except FileNotFoundError:
            out = (127, "", f"{argv[0]} introuvable")
        except subprocess.TimeoutExpired:
            out = (124, "", "Délai dépassé.")
        GLib.idle_add(lambda: (on_done(*out), False)[1])
    threading.Thread(target=worker, daemon=True).start()


def hopos_json(args: list[str], on_ok, on_err=None, timeout: int = 60) -> None:
    """`hopos --json …` → objet Python."""
    def done(code, out, err):
        try:
            data = json.loads(out) if out.strip() else None
        except json.JSONDecodeError:
            data = None
        if data is None and code != 0:
            if on_err:
                on_err(_clean_err(err) or f"Échec (code {code}).")
            return
        on_ok(data)
    capture([HOPOS, "--json", *args], done, timeout=timeout)


def _clean_err(err: str) -> str:
    return _last_line(err).lstrip("✘ ").strip()


def quick(win: "HoposWindow", argv: list[str], ok_text: str | None = None, then=None,
          stdin_text: str | None = None, timeout: int = 180) -> None:
    """Action courte : résultat en notification discrète, puis rafraîchissement."""
    def done(code, out, err):
        if code in PKEXEC_CODES and argv[:1] == ["pkexec"]:
            win.toast(PKEXEC_CODES[code])
        elif code == 0:
            win.toast(ok_text or _last_line(out) or "Fait.")
        else:
            win.toast(_clean_err(err) or _last_line(out) or f"Échec (code {code}).", 6)
        if then:
            then()
    capture(argv, done, stdin_text=stdin_text, timeout=timeout)


def spawn(argv: list[str]) -> None:
    """Lance une application détachée (navigateur jetable, terminal…)."""
    try:
        subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, env=_env())
    except OSError:
        pass


def open_path(path: str | Path) -> None:
    Gio.AppInfo.launch_default_for_uri(Gio.File.new_for_path(str(path)).get_uri(), None)


# ------------------------------------------------------------------ fenêtre

class StatusBand(Gtk.Box):
    """Bandeau d'état commun à toutes les applications : mission, profil réseau, VPN, coupe-circuit.

    Lecture seule et sans droits : fichiers d'état de /run/hopos et `hopos --json vpn list`.
    La teinte du fond résume la situation : vert (protégé), ambre (mission), rouge (bloqué).
    """

    def __init__(self):
        super().__init__(spacing=24)
        self.add_css_class("status-band")
        self.items = {}
        for key, caption in (("mission", "Mission"), ("profil", "Profil réseau"), ("vpn", "VPN"),
                             ("ks", "Coupe-circuit")):
            box = Gtk.Box(spacing=6)
            box.append(label(caption, ("band-caption",), mask=False))
            val = label("…", ("band-value",), mask=False)
            box.append(val)
            self.append(box)
            self.items[key] = val
        self.update()
        GLib.timeout_add_seconds(15, self._tick)

    def _tick(self) -> bool:
        if self.get_root() is None:
            return False
        self.update()
        return True

    def update(self) -> None:
        try:
            from hopos.common import get_profile, get_system_state
            from hopos.mission import active_name
            mission = active_name()
            profile = get_profile()
            ks = get_system_state("killswitch")
        except Exception:  # noqa: BLE001 — le bandeau ne doit jamais bloquer une application
            mission, profile, ks = None, "standard", ""
        self.items["mission"].set_text(shown(mission) if mission else "aucune")
        self.items["profil"].set_text(profile.capitalize())
        self.items["ks"].set_text({"": "inactif", "block": "blocage total"}.get(ks, "actif"))
        for cls in ("band-ok", "band-mission", "band-alert"):
            self.remove_css_class(cls)
        self.add_css_class("band-alert" if ks == "block" else "band-mission" if mission
                           else "band-ok" if ks else "band-neutral")

        def vpn(data):
            act = [v["nom"] for v in data.get("vpn", []) if v.get("actif")]
            self.items["vpn"].set_text(", ".join(act) + " · connecté" if act else "déconnecté")

        hopos_json(["vpn", "list"], vpn, lambda *_: self.items["vpn"].set_text("indisponible"), timeout=20)


class HoposWindow(ToolWindow):
    """Fenêtre « salle d'opérations » : navigation latérale, bandeau d'état, pages défilantes."""

    def __init__(self, app, title: str, brand: str, size=(1180, 820)):
        super().__init__(app, title, brand, size)
        self.header.remove(self.header_brand)
        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE, transition_duration=180,
                               hexpand=True)
        self.nav = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.nav.add_css_class("navigation-sidebar")
        self.nav.add_css_class("hopos-nav")
        self.nav.update_property([Gtk.AccessibleProperty.LABEL], [f"Sections de {title}"])
        self.nav.connect("row-selected", self._on_nav)
        self._rows: dict[str, Gtk.ListBoxRow] = {}
        side = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, hexpand=False)
        side.add_css_class("hopos-side")
        side.set_size_request(224, -1)
        name = Gtk.Label(label=title.removeprefix("hopOS ").strip(), xalign=0,
                         accessible_role=Gtk.AccessibleRole.HEADING)
        name.add_css_class("side-title")
        side.append(name)
        nav_scroll = scrolled(self.nav)
        nav_scroll.set_hexpand(False)
        nav_scroll.set_propagate_natural_width(True)
        side.append(nav_scroll)
        self.band = StatusBand()
        main = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, hexpand=True)
        main.append(self.band)
        main.append(self.stack)
        body = Gtk.Box()
        body.append(side)
        body.append(main)
        self.view.set_content(body)
        self.stack.connect("notify::visible-child-name", self._sync_nav)
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Actualiser (Ctrl+R)")
        refresh.connect("clicked", lambda *_: (self.band.update(), self.refresh()))
        self.header.pack_end(refresh)
        act = Gio.SimpleAction.new("refresh", None)
        act.connect("activate", lambda *_: (self.band.update(), self.refresh()))
        self.add_action(act)
        app.set_accels_for_action("win.refresh", ["<Control>r", "F5"])

    def page(self, name: str, title: str, icon: str) -> Gtk.Box:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.add_css_class("tool-page")
        heading = Gtk.Label(label=title, xalign=0, accessible_role=Gtk.AccessibleRole.HEADING)
        heading.add_css_class("page-title")
        box.append(heading)
        self.stack.add_named(scrolled(clamp(box, 980)), name)
        row = Gtk.ListBoxRow()
        row.page_name = name
        inner = Gtk.Box(spacing=12)
        inner.append(Gtk.Image(icon_name=icon))
        inner.append(label(title, mask=False))
        row.set_child(inner)
        self.nav.append(row)
        self._rows[name] = row
        if len(self._rows) == 1:
            self.nav.select_row(row)
        return box

    def _on_nav(self, _lb, row) -> None:
        if row is not None and self.stack.get_visible_child_name() != row.page_name:
            self.stack.set_visible_child_name(row.page_name)

    def _sync_nav(self, *_a) -> None:
        row = self._rows.get(self.stack.get_visible_child_name() or "")
        if row is not None and self.nav.get_selected_row() is not row:
            self.nav.select_row(row)

    def refresh(self) -> None:  # surchargé
        pass

    def run_output(self, title: str, argv: list[str], then=None, stdin_text: str | None = None,
                   note: str = "") -> None:
        OutputDialog(title, argv, then, stdin_text, note).present(self)

    def confirm(self, heading: str, body: str, action_label: str, on_yes, destructive=False,
                typed: str | None = None) -> None:
        """Confirmation ; `typed` exige de retaper un mot (destruction)."""
        dlg = Adw.AlertDialog(heading=heading, body=body)
        dlg.add_response("cancel", "Annuler")
        dlg.add_response("ok", action_label)
        dlg.set_default_response("cancel")
        dlg.set_close_response("cancel")
        dlg.set_response_appearance("ok", Adw.ResponseAppearance.DESTRUCTIVE if destructive
                                    else Adw.ResponseAppearance.SUGGESTED)
        if typed:
            entry = Gtk.Entry(placeholder_text=typed)
            entry.update_property([Gtk.AccessibleProperty.LABEL], [f"Retapez {typed}"])
            dlg.set_extra_child(entry)
            dlg.set_response_enabled("ok", False)
            entry.connect("changed", lambda e: dlg.set_response_enabled("ok", e.get_text() == typed))
        dlg.connect("response", lambda _d, r: on_yes() if r == "ok" else None)
        dlg.present(self)


# ------------------------------------------------------------------ dialogues

class OutputDialog(Adw.Dialog):
    """Exécute une commande longue et affiche sa sortie en direct (texte brut, masqué si présentation)."""

    def __init__(self, title: str, argv: list[str], then=None, stdin_text: str | None = None, note: str = ""):
        super().__init__(title=title, content_width=760, content_height=520)
        self.then, self.argv = then, argv
        self.proc: subprocess.Popen | None = None
        tv = Adw.ToolbarView()
        hb = Adw.HeaderBar()
        self.spinner = Adw.Spinner()
        hb.pack_start(self.spinner)
        tv.add_top_bar(hb)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        body.add_css_class("output-body")
        if note:
            body.append(label(note, ("muted",), wrap=True, mask=False))
        self.buffer = Gtk.TextBuffer()
        view = Gtk.TextView(buffer=self.buffer, editable=False, cursor_visible=False, monospace=True,
                            wrap_mode=Gtk.WrapMode.WORD_CHAR)
        view.add_css_class("output-log")
        view.update_property([Gtk.AccessibleProperty.LABEL], ["Sortie de la commande"])
        self.view_widget = view
        sw = Gtk.ScrolledWindow(vexpand=True, child=view)
        body.append(sw)
        self.status = label("En cours…", ("output-status",), mask=False)
        body.append(self.status)
        tv.set_content(body)
        self.set_child(tv)
        self.connect("closed", lambda *_: self._on_closed())
        threading.Thread(target=self._worker, args=(stdin_text,), daemon=True).start()

    def _append(self, text: str) -> None:
        self.buffer.insert(self.buffer.get_end_iter(), shown(text))
        self.view_widget.scroll_to_mark(self.buffer.get_insert(), 0, False, 0, 0)
        end = self.buffer.get_end_iter()
        self.buffer.place_cursor(end)

    def _worker(self, stdin_text):
        try:
            self.proc = subprocess.Popen(self.argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                         stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
                                         env=_env(), bufsize=1)
            if stdin_text is not None:
                self.proc.stdin.write(stdin_text)
                self.proc.stdin.close()
            for line in self.proc.stdout:
                GLib.idle_add(lambda l=line: (self._append(l), False)[1])
            code = self.proc.wait()
        except FileNotFoundError:
            code = 127
            GLib.idle_add(lambda: (self._append(f"{self.argv[0]} introuvable\n"), False)[1])
        GLib.idle_add(lambda: (self._finish(code), False)[1])

    def _finish(self, code: int) -> None:
        self.spinner.set_visible(False)
        if code in PKEXEC_CODES and self.argv[:1] == ["pkexec"]:
            text, css = PKEXEC_CODES[code], "warn"
        elif code == 0:
            text, css = "Terminé.", "ok"
        else:
            text, css = f"Échec (code {code}).", "bad"
        self.status.set_text(text)
        self.status.add_css_class(css)
        if self.then:
            self.then()

    def _on_closed(self):
        # Fermer la fenêtre ne tue pas une action système en cours (mise à jour…) : elle se termine.
        pass


def row(title: str, subtitle: str = "", icon: str | None = None, mono=False) -> Adw.ActionRow:
    r = Adw.ActionRow()
    r.set_use_markup(False)
    r.set_title(shown(title))
    if subtitle:
        r.set_subtitle(shown(subtitle))
    if mono:
        r.add_css_class("property")
    if icon:
        r.add_prefix(Gtk.Image(icon_name=icon))
    return r


def button(text: str, cb, css: str | None = None, icon: str | None = None, tooltip: str = "") -> Gtk.Button:
    b = Gtk.Button(valign=Gtk.Align.CENTER, tooltip_text=tooltip or None)
    if icon:
        content = Adw.ButtonContent(icon_name=icon, label=text)
        b.set_child(content)
    else:
        b.set_label(text)
    if css:
        b.add_css_class(css)
    b.connect("clicked", lambda *_: cb())
    return b


def tag(text: str, kind: str = "accent") -> Gtk.Label:
    t = label(text, ("tag", kind), xalign=0.5, mask=False)
    t.set_valign(Gtk.Align.CENTER)
    return t


def hero(icon: str) -> tuple[Gtk.Box, Gtk.Image, Gtk.Label, Gtk.Label]:
    box = Gtk.Box(spacing=20)
    box.add_css_class("hero")
    img = Gtk.Image(icon_name=icon, pixel_size=48)
    img.add_css_class("hero-icon")
    box.append(img)
    txt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, valign=Gtk.Align.CENTER, hexpand=True)
    title = label("…", ("hero-title",), mask=False, wrap=True)
    sub = label("", ("hero-sub",), wrap=True)
    txt.append(title)
    txt.append(sub)
    box.append(txt)
    return box, img, title, sub


def set_hero_state(box: Gtk.Box, state: str) -> None:
    for s in ("state-ok", "state-learning", "state-alert", "state-off"):
        box.remove_css_class(s)
    box.add_css_class(f"state-{state}")


def entry_row(title: str, placeholder: str = "", password=False) -> Adw.EntryRow:
    r = Adw.PasswordEntryRow(title=title) if password else Adw.EntryRow(title=title)
    if placeholder:
        r.set_tooltip_text(placeholder)
    return r


def combo_row(title: str, items: list[str], subtitle: str = "") -> Adw.ComboRow:
    r = Adw.ComboRow(title=title, model=Gtk.StringList.new(items))
    if subtitle:
        r.set_subtitle(subtitle)
    return r


def combo_value(r: Adw.ComboRow) -> str:
    item = r.get_selected_item()
    return item.get_string() if item else ""

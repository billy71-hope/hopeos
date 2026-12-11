"""Socle commun des outils hopOS (Sentinelle, Wi-Fi, Web, Trafic) : application, fenêtre, widgets."""

from __future__ import annotations

import math
import sys
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from .common import ACCENT_RGB, BG_RGB, INK, MUTED_RGB, SEV_RGB, label  # noqa: E402

CSS_PATH = Path(__file__).with_name("style.css")
TOOLS_CSS = Path(__file__).with_name("tools.css")


class ToolWindow(Adw.ApplicationWindow):
    """Fenêtre hopOS : en-tête avec marque, notifications discrètes (toasts), contenu."""

    def __init__(self, app, title: str, brand: str, size=(1240, 800)):
        super().__init__(application=app, title=title)
        self.add_css_class("radar")
        self.set_default_size(*size)
        self.toasts = Adw.ToastOverlay()
        self.set_content(self.toasts)
        self.view = Adw.ToolbarView()
        self.toasts.set_child(self.view)
        self.header = Adw.HeaderBar()
        self.header_brand = label(brand, ("brand",), mask=False)
        self.header.pack_start(self.header_brand)
        self.view.add_top_bar(self.header)

    def toast(self, text: str, timeout: int = 4) -> None:
        t = Adw.Toast.new(text)
        t.set_timeout(timeout)
        self.toasts.add_toast(t)

    def add_menu(self, items: list[tuple[str, str, callable]]) -> None:
        menu = Gio.Menu()
        for title, name, cb in items:
            menu.append(title, f"win.{name}")
            act = Gio.SimpleAction.new(name, None)
            act.connect("activate", lambda *_a, f=cb: f())
            self.add_action(act)
        self.header.pack_end(Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu,
                                            tooltip_text="Menu principal"))


class ToolApp(Adw.Application):
    def __init__(self, app_id: str, window_factory, extra_css=()):
        super().__init__(application_id=app_id, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.window_factory = window_factory
        self.extra_css = tuple(extra_css)
        self.window = None

    def do_startup(self):
        Adw.Application.do_startup(self)
        Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_LIGHT)
        for path in (CSS_PATH, TOOLS_CSS, *self.extra_css):
            provider = Gtk.CssProvider()
            provider.load_from_path(str(path))
            Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), provider,
                                                      Gtk.STYLE_PROVIDER_PRIORITY_USER + 1)

    def do_activate(self):
        if self.window is None:
            self.window = self.window_factory(self)
        self.window.present()


def run(app_id: str, window_factory, extra_css=()) -> int:
    return ToolApp(app_id, window_factory, extra_css).run(sys.argv[:1])


# ------------------------------------------------------------------ widgets partagés

def kpi(value: str, caption: str) -> tuple[Gtk.Box, Gtk.Label]:
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
    box.add_css_class("tool-kpi")
    v = label(value, ("tool-kpi-value",), mask=False)
    box.append(v)
    box.append(label(caption, ("tool-kpi-label",), mask=False))
    return box, v


def section(title: str) -> Gtk.Label:
    return label(title, ("tool-section",), mask=False)


def scrolled(child, vexpand=True) -> Gtk.ScrolledWindow:
    sw = Gtk.ScrolledWindow(vexpand=vexpand, hexpand=True)
    sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    sw.set_child(child)
    return sw


def boxed_list() -> Gtk.ListBox:
    lb = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
    lb.add_css_class("boxed-list")
    return lb


def clamp(child, width=1100) -> Adw.Clamp:
    c = Adw.Clamp(maximum_size=width, tightening_threshold=width - 200)
    c.set_child(child)
    return c


class BarList(Gtk.DrawingArea):
    """Classement horizontal (protocoles, interlocuteurs…) dessiné en Cairo, sans balisage."""

    def __init__(self, rows: int = 8, unit=None):
        super().__init__()
        self.items: list[tuple[str, float]] = []
        self.rows = rows
        self.unit = unit or (lambda v: f"{int(v)}")
        self.set_content_height(rows * 26 + 4)
        self.set_hexpand(True)
        self.set_draw_func(self._draw)

    def set_items(self, items) -> None:
        self.items = [(str(k), float(v)) for k, v in items][: self.rows]
        self.queue_draw()

    def _draw(self, _a, cr, w, _h):
        gi.require_version("PangoCairo", "1.0")
        from gi.repository import Pango, PangoCairo
        if not self.items:
            return
        top = max(v for _k, v in self.items) or 1
        layout = PangoCairo.create_layout(cr)
        layout.set_font_description(Pango.FontDescription.from_string("IBM Plex Mono 8.5"))
        for i, (k, v) in enumerate(self.items):
            y = i * 26 + 2
            cr.set_source_rgb(*BG_RGB)
            _round(cr, 0, y, w, 22, 5)
            cr.fill()
            cr.set_source_rgba(*ACCENT_RGB, 0.16)
            _round(cr, 0, y, max(6, (w - 2) * v / top), 22, 5)
            cr.fill()
            cr.set_source_rgb(*INK)
            layout.set_text(k[:48], -1)
            cr.move_to(8, y + 4)
            PangoCairo.show_layout(cr, layout)
            layout.set_text(self.unit(v), -1)
            tw = layout.get_pixel_size()[0]
            cr.set_source_rgb(*MUTED_RGB)
            cr.move_to(w - tw - 8, y + 4)
            PangoCairo.show_layout(cr, layout)


def _round(cr, x, y, w, h, r):
    r = min(r, h / 2, w / 2)
    cr.new_path()
    cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    cr.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
    cr.close_path()


def human_bytes(n: float) -> str:
    for unit in ("o", "Ko", "Mo", "Go"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} To"


def sev_color(sev: str) -> tuple[float, float, float]:
    return SEV_RGB.get(sev, SEV_RGB["info"])


def idle(fn, *args):
    GLib.idle_add(lambda: (fn(*args), False)[1])

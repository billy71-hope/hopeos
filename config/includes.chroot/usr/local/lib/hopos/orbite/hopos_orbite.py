"""hopOS Orbite — les applications hopOS disposées sur un cercle qui tourne, au centre du bureau.

Fenêtre transparente posée sur le bureau (sous les autres fenêtres, sur tous les espaces de travail).
- rotation lente (un tour en 90 s) ; immobile si les animations sont désactivées dans le système ;
- au survol : la rotation s'arrête, l'icône grossit et son nom s'affiche au centre ;
- clic : lance l'application (via son fichier .desktop, jamais par un shell) ;
- clavier : Tab / flèches pour parcourir, Entrée pour lancer (accessibilité).

Usage : hopos-orbite            (widget de bureau)
        hopos-orbite --png F    (rendu dans une image, pour tests et captures)
"""

from __future__ import annotations

import math
import os
import sys
import time

# Sous GNOME (Wayland), une fenêtre ne peut pas se placer sur le bureau : le cercle passe
# par XWayland, où GNOME respecte le type « bureau » (sous les fenêtres, hors Alt+Tab).
# GDK lit ce choix à l'import : on le pose avant, puis on le retire de l'environnement pour
# que les applications lancées depuis le cercle gardent leur affichage normal.
_BACKEND_AVANT = os.environ.get("GDK_BACKEND")
os.environ["GDK_BACKEND"] = "x11"

import gi  # noqa: E402

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Pango, PangoCairo  # noqa: E402

if _BACKEND_AVANT is None:
    del os.environ["GDK_BACKEND"]
else:
    os.environ["GDK_BACKEND"] = _BACKEND_AVANT

# Applications hopOS, dans l'ordre du cercle (les absentes sont ignorées)
APPS = [
    "org.hopos.Centre.desktop", "org.hopos.Missions.desktop", "org.hopos.Radar.desktop",
    "org.hopos.Sentinelle.desktop", "org.hopos.RadarWifi.desktop", "org.hopos.RadarWeb.desktop",
    "org.hopos.Trafic.desktop", "org.hopos.Arsenal.desktop", "org.hopos.Bouclier.desktop",
    "org.hopos.Anonymat.desktop", "org.hopos.Coffres.desktop", "hopos-guide.desktop",
]
SIZE = 460            # côté de la fenêtre (px)
RING = 172            # rayon du cercle des icônes
ICON = 52             # taille des icônes
TURN_SECONDS = 90     # durée d'un tour complet

# Palette hopOS (mêmes valeurs que les jetons --color-*)
INK = (0.055, 0.102, 0.169)
MUTED = (0.333, 0.384, 0.459)
ACCENT = (0.114, 0.373, 0.820)
OK = (0.071, 0.502, 0.310)


def load_apps() -> list[Gio.DesktopAppInfo]:
    apps = []
    for name in APPS:
        try:
            info = Gio.DesktopAppInfo.new(name)
        except TypeError:
            info = None
        if info is not None:
            apps.append(info)
    return apps


def icon_pixbuf(info: Gio.DesktopAppInfo, size: int):
    theme = Gtk.IconTheme.get_default()
    gicon = info.get_icon()
    try:
        if gicon is not None:
            found = theme.lookup_by_gicon(gicon, size, Gtk.IconLookupFlags.FORCE_SIZE)
            if found is not None:
                return found.load_icon()
        return theme.load_icon("application-x-executable", size, Gtk.IconLookupFlags.FORCE_SIZE)
    except GLib.Error:
        return None


class Scene:
    """Dessin et géométrie du cercle (partagés par le widget et le rendu PNG)."""

    def __init__(self, apps):
        self.apps = apps
        self.icons = [icon_pixbuf(a, ICON * 2) for a in apps]
        self.angle = 0.0
        self.hover = -1

    def positions(self):
        n = max(1, len(self.apps))
        c = SIZE / 2
        for i in range(len(self.apps)):
            a = self.angle + math.tau * i / n - math.pi / 2
            yield i, c + RING * math.cos(a), c + RING * math.sin(a)

    def hit(self, x: float, y: float) -> int:
        for i, px, py in self.positions():
            if (x - px) ** 2 + (y - py) ** 2 <= (ICON * 0.62) ** 2:
                return i
        return -1

    def draw(self, cr) -> None:
        c = SIZE / 2
        # Anneaux : un cercle plein très léger, l'orbite, un cercle intérieur pointillé
        cr.arc(c, c, RING + ICON * 0.9, 0, math.tau)
        cr.set_source_rgba(1, 1, 1, 0.55)
        cr.fill()
        cr.set_line_width(1.5)
        cr.arc(c, c, RING, 0, math.tau)
        cr.set_source_rgba(*ACCENT, 0.35)
        cr.stroke()
        cr.set_dash([3, 6])
        cr.arc(c, c, RING * 0.56, 0, math.tau)
        cr.set_source_rgba(*OK, 0.45)
        cr.stroke()
        cr.set_dash([])
        # Centre : nom de l'application survolée, sinon la marque
        layout = PangoCairo.create_layout(cr)
        if self.hover >= 0:
            title = self.apps[self.hover].get_name().removeprefix("hopOS ").strip()
            sub = "Cliquer pour ouvrir"
        else:
            title, sub = "hopOS", f"{len(self.apps)} applications"
        layout.set_font_description(Pango.FontDescription.from_string("IBM Plex Sans Condensed SemiBold 19"))
        layout.set_width(int(RING * 1.0 * Pango.SCALE))
        layout.set_alignment(Pango.Alignment.CENTER)
        layout.set_wrap(Pango.WrapMode.WORD)
        layout.set_text(title, -1)
        tw, th = layout.get_pixel_size()
        cr.set_source_rgb(*INK)
        cr.move_to(c - RING * 0.5, c - th + 2)
        PangoCairo.show_layout(cr, layout)
        layout.set_font_description(Pango.FontDescription.from_string("IBM Plex Sans 10"))
        layout.set_text(sub, -1)
        cr.set_source_rgb(*MUTED)
        cr.move_to(c - RING * 0.5, c + 6)
        PangoCairo.show_layout(cr, layout)
        # Icônes, chacune sur une pastille blanche
        for i, px, py in self.positions():
            scale = 1.18 if i == self.hover else 1.0
            r = ICON * 0.62 * scale
            cr.arc(px, py + 1.5, r, 0, math.tau)
            cr.set_source_rgba(*INK, 0.10)
            cr.fill()
            cr.arc(px, py, r, 0, math.tau)
            cr.set_source_rgb(1, 1, 1)
            cr.fill_preserve()
            cr.set_line_width(2 if i == self.hover else 1)
            cr.set_source_rgba(*(ACCENT if i == self.hover else INK), 0.9 if i == self.hover else 0.12)
            cr.stroke()
            pb = self.icons[i]
            if pb is not None:
                s = ICON * 0.78 * scale
                cr.save()
                cr.translate(px - s / 2, py - s / 2)
                cr.scale(s / pb.get_width(), s / pb.get_height())
                Gdk.cairo_set_source_pixbuf(cr, pb, 0, 0)
                cr.paint()
                cr.restore()


class Orbite(Gtk.Window):
    def __init__(self, scene: Scene):
        super().__init__(title="hopOS Orbite")
        self.scene = scene
        self.set_default_size(SIZE, SIZE)
        self.set_decorated(False)
        self.set_resizable(False)
        self.set_skip_taskbar_hint(True)
        self.set_skip_pager_hint(True)
        self.set_keep_below(True)
        self.set_type_hint(Gdk.WindowTypeHint.DESKTOP)
        self.stick()
        self.set_app_paintable(True)
        visual = self.get_screen().get_rgba_visual()
        if visual is not None:
            self.set_visual(visual)
        # Centré sur l'écran principal (zone utile : hors barre du haut et dock)
        mon = self.get_display().get_primary_monitor() or self.get_display().get_monitor(0)
        if mon is not None:
            area = mon.get_workarea()
            self.move(area.x + (area.width - SIZE) // 2, area.y + (area.height - SIZE) // 2)
        area = Gtk.DrawingArea(can_focus=True)
        area.add_events(Gdk.EventMask.POINTER_MOTION_MASK | Gdk.EventMask.BUTTON_PRESS_MASK
                        | Gdk.EventMask.LEAVE_NOTIFY_MASK | Gdk.EventMask.KEY_PRESS_MASK)
        area.connect("draw", self._draw)
        area.connect("motion-notify-event", self._motion)
        area.connect("leave-notify-event", self._leave)
        area.connect("button-press-event", self._click)
        area.connect("key-press-event", self._key)
        self.add(area)
        self.area = area
        acc = area.get_accessible()
        if acc is not None:
            acc.set_name("Applications hopOS : flèches pour choisir, Entrée pour ouvrir")
        settings = Gtk.Settings.get_default()
        self.animate = bool(settings.get_property("gtk-enable-animations")) if settings else True
        self._last = time.monotonic()
        if self.animate:
            GLib.timeout_add(40, self._tick)

    def _draw(self, _w, cr):
        cr.set_operator(0)  # CLEAR : fond transparent
        cr.paint()
        cr.set_operator(2)  # OVER
        self.scene.draw(cr)
        return True

    def _tick(self) -> bool:
        now = time.monotonic()
        if self.scene.hover < 0:
            self.scene.angle = (self.scene.angle + math.tau * (now - self._last) / TURN_SECONDS) % math.tau
            self.area.queue_draw()
        self._last = now
        return True

    def _motion(self, _w, ev):
        i = self.scene.hit(ev.x, ev.y)
        if i != self.scene.hover:
            self.scene.hover = i
            win = self.area.get_window()
            if win is not None:
                cursor = Gdk.Cursor.new_from_name(self.get_display(), "pointer" if i >= 0 else "default")
                win.set_cursor(cursor)
            self.area.queue_draw()

    def _leave(self, *_a):
        self.scene.hover = -1
        self.area.queue_draw()

    def _launch(self, i: int) -> None:
        if 0 <= i < len(self.scene.apps):
            try:
                self.scene.apps[i].launch([], Gdk.Display.get_default().get_app_launch_context())
            except GLib.Error as exc:
                print(f"Lancement impossible : {exc.message}", file=sys.stderr)

    def _click(self, _w, ev):
        if ev.button == 1:
            self._launch(self.scene.hit(ev.x, ev.y))
        return True

    def _key(self, _w, ev):
        n = len(self.scene.apps)
        if not n:
            return False
        key = ev.keyval
        if key in (Gdk.KEY_Right, Gdk.KEY_Down, Gdk.KEY_Tab):
            self.scene.hover = (self.scene.hover + 1) % n
        elif key in (Gdk.KEY_Left, Gdk.KEY_Up, Gdk.KEY_ISO_Left_Tab):
            self.scene.hover = (self.scene.hover - 1) % n
        elif key in (Gdk.KEY_Return, Gdk.KEY_KP_Enter, Gdk.KEY_space):
            self._launch(self.scene.hover)
        elif key == Gdk.KEY_Escape:
            self.scene.hover = -1
        else:
            return False
        self.area.queue_draw()
        return True


def render_png(path: str, angle: float = 0.35, hover: int = -1) -> None:
    import cairo

    scene = Scene(load_apps())
    scene.angle, scene.hover = angle, hover
    surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, SIZE, SIZE)
    scene.draw(cairo.Context(surf))
    surf.write_to_png(path)


def main(argv: list[str]) -> int:
    if len(argv) >= 3 and argv[1] == "--png":
        render_png(argv[2], hover=int(argv[3]) if len(argv) > 3 and argv[3].isdigit() else -1)
        return 0
    win = Orbite(Scene(load_apps()))
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    Gtk.main()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

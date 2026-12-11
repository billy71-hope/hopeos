"""Carte interactive du réseau.

Disposition radiale autour de la passerelle, appareils regroupés par famille dans des secteurs,
liens courbes parcourus de « paquets » animés, halos selon la gravité, zoom et déplacement.
Les animations respectent le réglage « animations désactivées » du système (mouvement réduit).
La liste « Appareils » reste l'équivalent accessible au clavier et aux lecteurs d'écran.
"""

from __future__ import annotations

import math
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("PangoCairo", "1.0")
import cairo  # noqa: E402
from gi.repository import Gtk, Pango, PangoCairo  # noqa: E402

from .common import (ACCENT_RGB, BG_RGB, INK, MUTED_RGB, SEV_RGB, SURFACE_RGB,  # noqa: E402
                     shown)  # noqa: E402

ACCENT = ACCENT_RGB
TEXT = INK
MUTED = MUTED_RGB
BG = BG_RGB
SURFACE = SURFACE_RGB
SURFACE_2 = (0.067, 0.102, 0.180)

NODE_R = 20
GW_R = 32
RING_0 = 210          # rayon du premier anneau (coordonnées « monde »)
RING_STEP = 120
NODE_SPACING = 118    # distance minimale entre deux appareils sur un anneau
TOP_GAP = 0.62        # angle laissé libre en haut pour le lien Internet (radians)
GROUP_GAP = 0.16

GROUPS = [
    ("Infrastructure", {"reseau"}),
    ("Ordinateurs", {"pc_windows", "pc_linux", "mac"}),
    ("Serveurs et stockage", {"serveur", "nas"}),
    ("Mobiles", {"telephone"}),
    ("Objets connectés", {"camera", "imprimante", "tv", "iot"}),
    ("Non identifiés", {"inconnu"}),
]


def _ease(t: float) -> float:
    return 0.5 - 0.5 * math.cos(math.pi * max(0.0, min(1.0, t)))


class NetworkMap(Gtk.DrawingArea):
    def __init__(self, on_select):
        super().__init__()
        self.on_select = on_select
        self.hosts: list[dict] = []
        self.net: dict = {}
        self.world: list[tuple[float, float]] = []
        self.sectors: list[tuple[str, int, float, float]] = []
        self.gw_idx: int | None = None
        self.r_max = RING_0
        self.hover = -1
        self.selected_ip: str | None = None
        self.scanning = False
        self.user_zoom = 1.0
        self.pan = [0.0, 0.0]
        self._drag_origin = (0.0, 0.0)
        self._t0 = time.monotonic()
        self._appear = 0.0
        self._tick = None
        self._view = (0.0, 0.0, 1.0)   # décalage x, décalage y, échelle

        self.set_hexpand(True)
        self.set_vexpand(True)
        self.set_focusable(True)
        self.set_draw_func(self._draw)
        self.set_has_tooltip(True)
        self.connect("query-tooltip", self._tooltip)

        click = Gtk.GestureClick()
        click.connect("pressed", self._clicked)
        self.add_controller(click)
        motion = Gtk.EventControllerMotion()
        motion.connect("motion", self._motion)
        motion.connect("leave", lambda *_: self._set_hover(-1))
        self.add_controller(motion)
        scroll = Gtk.EventControllerScroll(flags=Gtk.EventControllerScrollFlags.VERTICAL)
        scroll.connect("scroll", self._scrolled)
        self.add_controller(scroll)
        drag = Gtk.GestureDrag()
        drag.connect("drag-begin", lambda _g, _x, _y: setattr(self, "_drag_origin", tuple(self.pan)))
        drag.connect("drag-update", self._dragged)
        self.add_controller(drag)
        self.update_property([Gtk.AccessibleProperty.LABEL], ["Carte du réseau"])

    # ---------------------------------------------------------------- réglages
    @staticmethod
    def _animations() -> bool:
        settings = Gtk.Settings.get_default()
        return bool(settings is None or settings.props.gtk_enable_animations)

    def _ensure_tick(self):
        want = bool(self.hosts) and self._animations()
        if want and self._tick is None:
            self._tick = self.add_tick_callback(lambda *_: (self.queue_draw(), True)[1])
        elif not want and self._tick is not None:
            self.remove_tick_callback(self._tick)
            self._tick = None

    # ---------------------------------------------------------------- données
    def set_data(self, hosts: list[dict], net: dict):
        self.hosts = list(hosts)
        self.net = net or {}
        self._compute_layout()
        self._appear = time.monotonic()
        self.reset_view()
        self.update_property([Gtk.AccessibleProperty.LABEL],
                             [f"Carte du réseau : {len(hosts)} appareils. Détail dans l'onglet Appareils."])
        self._ensure_tick()
        self.queue_draw()

    def set_selected(self, ip: str | None):
        self.selected_ip = ip
        self.queue_draw()

    def set_scanning(self, scanning: bool):
        self.scanning = scanning
        self._ensure_tick()
        if scanning and self._tick is None and self._animations():
            self._tick = self.add_tick_callback(lambda *_: (self.queue_draw(), True)[1])
        self.queue_draw()

    def zoom(self, factor: float):
        self.user_zoom = max(0.4, min(3.0, self.user_zoom * factor))
        self.queue_draw()

    def reset_view(self):
        self.user_zoom = 1.0
        self.pan = [0.0, 0.0]
        self.queue_draw()

    # ---------------------------------------------------------------- disposition
    def _compute_layout(self):
        n = len(self.hosts)
        self.world = [(0.0, 0.0)] * n
        self.gw_idx = next((i for i, h in enumerate(self.hosts) if h.get("is_gateway")), None)
        members: list[tuple[str, list[int]]] = []
        for title, types in GROUPS:
            idx = [i for i, h in enumerate(self.hosts) if i != self.gw_idx and h.get("type", "inconnu") in types]
            idx.sort(key=lambda i: (["critique", "haute", "moyenne", "faible", "info", "aucune"]
                                    .index(self.hosts[i].get("worst", "aucune")), self.hosts[i]["ip"]))
            if idx:
                members.append((title, idx))
        self.sectors = []
        if not members:
            self.r_max = RING_0
            return
        # Nombre d'anneaux nécessaire pour que les appareils ne se chevauchent pas
        usable = 2 * math.pi - TOP_GAP - GROUP_GAP * (len(members) - 1)
        total = sum(len(m) for _t, m in members)
        rings = 1
        while True:
            cap = sum(int(usable * (RING_0 + k * RING_STEP) / NODE_SPACING) for k in range(rings))
            if cap >= total or rings >= 6:
                break
            rings += 1
        weights = [max(len(m), 1.6) for _t, m in members]
        span_total = sum(weights)
        angle = -math.pi / 2 + TOP_GAP / 2
        for (title, idx), wgt in zip(members, weights):
            span = usable * wgt / span_total
            # Répartition sur les anneaux : on remplit d'abord l'anneau intérieur
            per_ring = [max(1, int(span * (RING_0 + k * RING_STEP) / NODE_SPACING)) for k in range(rings)]
            pos = 0
            for k in range(rings):
                chunk = idx[pos:pos + per_ring[k]]
                if not chunk:
                    break
                r = RING_0 + k * RING_STEP
                for j, i in enumerate(chunk):
                    a = angle + span * (j + 0.5) / len(chunk)
                    self.world[i] = (r * math.cos(a), r * math.sin(a))
                pos += len(chunk)
            if pos < len(idx):  # débordement improbable : dernier anneau
                r = RING_0 + rings * RING_STEP
                rest = idx[pos:]
                for j, i in enumerate(rest):
                    a = angle + span * (j + 0.5) / len(rest)
                    self.world[i] = (r * math.cos(a), r * math.sin(a))
            self.sectors.append((title, len(idx), angle, angle + span))
            angle += span + GROUP_GAP
        self.r_max = max(math.hypot(x, y) for x, y in self.world) if self.world else RING_0

    # ---------------------------------------------------------------- repère écran / monde
    def _update_view(self, w: int, h: int):
        extent = self.r_max + 120
        fit = min(w / (2 * extent), (h - 40) / (2 * (extent + 30)))
        scale = max(0.35, min(1.25, fit)) * self.user_zoom
        ox = w / 2 + self.pan[0]
        oy = h / 2 + 24 + self.pan[1]
        self._view = (ox, oy, scale)

    def _to_world(self, x: float, y: float) -> tuple[float, float]:
        ox, oy, s = self._view
        return (x - ox) / s, (y - oy) / s

    def _hit(self, x: float, y: float) -> int:
        wx, wy = self._to_world(x, y)
        for i, (px, py) in enumerate(self.world):
            r = GW_R if i == self.gw_idx else NODE_R
            if (wx - px) ** 2 + (wy - py) ** 2 <= (r + 8) ** 2:
                return i
        return -1

    # ---------------------------------------------------------------- primitives
    def _layout(self, cr, text: str, size: float, mono=False, bold=False, spacing=0):
        layout = PangoCairo.create_layout(cr)
        fd = Pango.FontDescription.from_string(("IBM Plex Mono" if mono else "IBM Plex Sans") + " 10")
        fd.set_absolute_size(size * Pango.SCALE)
        fd.set_weight(Pango.Weight.BOLD if bold else Pango.Weight.NORMAL)
        layout.set_font_description(fd)
        if spacing:
            attrs = Pango.AttrList()
            attrs.insert(Pango.attr_letter_spacing_new(int(spacing * Pango.SCALE)))
            layout.set_attributes(attrs)
        layout.set_text(text, -1)  # texte brut : aucun balisage interprété
        return layout

    def _show(self, cr, layout, x, y, color, alpha=1.0, center=True):
        tw, th = layout.get_pixel_size()
        cr.set_source_rgba(*color, alpha)
        cr.move_to(x - tw / 2 if center else x, y)
        PangoCairo.show_layout(cr, layout)
        cr.new_path()
        return tw, th

    @staticmethod
    def _rounded(cr, x, y, w, h, r):
        cr.new_sub_path()
        cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
        cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
        cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
        cr.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
        cr.close_path()

    @staticmethod
    def _glow(cr, x, y, r, color, alpha):
        g = cairo.RadialGradient(x, y, 0, x, y, r)
        g.add_color_stop_rgba(0, *color, alpha)
        g.add_color_stop_rgba(1, *color, 0)
        cr.set_source(g)
        cr.new_path()
        cr.arc(x, y, r, 0, 2 * math.pi)
        cr.fill()

    def _glyph(self, cr, kind: str, x: float, y: float, s: float = 1.0):
        """Pictogrammes vectoriels (traits fins, lisibles à toutes les échelles)."""
        cr.save()
        cr.translate(x, y)
        cr.scale(s, s)
        cr.new_path()
        cr.set_line_width(1.7)
        cr.set_line_cap(cairo.LINE_CAP_ROUND)
        cr.set_line_join(cairo.LINE_JOIN_ROUND)
        cr.set_source_rgb(*TEXT)
        if kind in ("pc_windows", "pc_linux", "mac"):
            self._rounded(cr, -9, -8, 18, 12, 2); cr.stroke()
            cr.move_to(-4, 8); cr.line_to(4, 8); cr.move_to(0, 4); cr.line_to(0, 8); cr.stroke()
        elif kind == "telephone":
            self._rounded(cr, -5.5, -9.5, 11, 19, 2.5); cr.stroke()
            cr.arc(0, 6, 1.1, 0, 2 * math.pi); cr.fill()
        elif kind in ("routeur", "reseau"):
            self._rounded(cr, -10, 0, 20, 7, 2); cr.stroke()
            for dx in (-5, 5):
                cr.move_to(dx, 0); cr.line_to(dx * 1.5, -8); cr.stroke()
            cr.arc(-5, 3.5, 0.9, 0, 2 * math.pi); cr.fill()
            cr.arc(-1.5, 3.5, 0.9, 0, 2 * math.pi); cr.fill()
        elif kind == "imprimante":
            self._rounded(cr, -10, -3, 20, 9, 2); cr.stroke()
            cr.rectangle(-6, -9, 12, 6); cr.stroke()
            cr.rectangle(-6, 3, 12, 6); cr.stroke()
        elif kind == "camera":
            self._rounded(cr, -9, -6, 15, 10, 2); cr.stroke()
            cr.arc(-1.5, -1, 2.6, 0, 2 * math.pi); cr.stroke()
            cr.move_to(6, -3); cr.line_to(10, -5); cr.line_to(10, 3); cr.line_to(6, 1); cr.stroke()
        elif kind in ("serveur", "nas"):
            for dy in (-9, -2.5, 4):
                self._rounded(cr, -9, dy, 18, 5.5, 1.5); cr.stroke()
                cr.arc(-5.5, dy + 2.75, 0.9, 0, 2 * math.pi); cr.fill()
        elif kind == "tv":
            self._rounded(cr, -10, -7, 20, 13, 2); cr.stroke()
            cr.move_to(-4, 9); cr.line_to(4, 9); cr.stroke()
        elif kind == "iot":
            cr.arc(0, 2, 2.2, 0, 2 * math.pi); cr.fill()
            for r in (6, 10):
                cr.new_path(); cr.arc(0, 2, r, -2.5, -0.64); cr.stroke()
        elif kind == "globe":
            cr.arc(0, 0, 10, 0, 2 * math.pi); cr.stroke()
            cr.save(); cr.scale(0.45, 1); cr.arc(0, 0, 10, 0, 2 * math.pi); cr.restore(); cr.stroke()
            cr.move_to(-10, 0); cr.line_to(10, 0); cr.move_to(-8.5, -5); cr.line_to(8.5, -5)
            cr.move_to(-8.5, 5); cr.line_to(8.5, 5); cr.stroke()
        else:
            cr.arc(0, -2, 5, math.pi, 2.2 * math.pi); cr.stroke()
            cr.move_to(0, 3); cr.line_to(0, 5); cr.stroke()
            cr.arc(0, 8.5, 1.1, 0, 2 * math.pi); cr.fill()
        cr.restore()

    @staticmethod
    def _bezier_point(p0, p1, p2, t):
        u = 1 - t
        return (u * u * p0[0] + 2 * u * t * p1[0] + t * t * p2[0],
                u * u * p0[1] + 2 * u * t * p1[1] + t * t * p2[1])

    @staticmethod
    def _control(p0, p2, bend=0.18):
        mx, my = (p0[0] + p2[0]) / 2, (p0[1] + p2[1]) / 2
        dx, dy = p2[0] - p0[0], p2[1] - p0[1]
        return (mx - dy * bend, my + dx * bend)

    # ---------------------------------------------------------------- dessin
    def _background(self, cr, w, h):
        cr.set_source_rgb(*BG)
        cr.paint()
        ox, oy, s = self._view
        g = cairo.RadialGradient(ox, oy, 0, ox, oy, max(w, h) * 0.7)
        g.add_color_stop_rgba(0, 0.043, 0.098, 0.180, 1)
        g.add_color_stop_rgba(1, *BG, 1)
        cr.set_source(g)
        cr.paint()
        cr.set_source_rgba(*MUTED, 0.07)
        step = 26
        for gx in range(step // 2, w, step):
            for gy in range(step // 2, h, step):
                cr.rectangle(gx, gy, 1.1, 1.1)
        cr.fill()

    def _draw(self, _area, cr, w: int, h: int):
        self._update_view(w, h)
        self._background(cr, w, h)
        if not self.hosts:
            return
        now = time.monotonic()
        t = now - self._t0
        animate = self._animations()
        appear = _ease((now - self._appear) / 0.7) if animate else 1.0
        ox, oy, s = self._view

        cr.save()
        cr.translate(ox, oy)
        cr.scale(s, s)
        center = self.world[self.gw_idx] if self.gw_idx is not None else (0.0, 0.0)

        # Anneaux du radar + graduations
        rings = sorted({round(math.hypot(x, y)) for i, (x, y) in enumerate(self.world) if i != self.gw_idx})
        for k, r in enumerate(rings or [RING_0]):
            cr.new_path()
            cr.arc(0, 0, r, 0, 2 * math.pi)
            cr.set_source_rgba(*ACCENT, 0.09 - 0.015 * k)
            cr.set_line_width(1 / s)
            cr.stroke()
        outer = self.r_max + 34
        cr.set_line_width(1 / s)
        for d in range(0, 360, 6):
            a = math.radians(d)
            ln = 9 if d % 30 == 0 else 4
            cr.move_to(outer * math.cos(a), outer * math.sin(a))
            cr.line_to((outer + ln) * math.cos(a), (outer + ln) * math.sin(a))
        cr.set_source_rgba(*ACCENT, 0.16)
        cr.stroke()

        # Balayage radar pendant un audit
        if self.scanning:
            a = t * 1.4 if animate else 0
            sweep = cairo.RadialGradient(0, 0, 0, 0, 0, outer)
            sweep.add_color_stop_rgba(0, *ACCENT, 0.16)
            sweep.add_color_stop_rgba(1, *ACCENT, 0.02)
            cr.move_to(0, 0)
            cr.arc(0, 0, outer, a - 0.7, a)
            cr.close_path()
            cr.set_source(sweep)
            cr.fill()
            cr.move_to(0, 0)
            cr.line_to(outer * math.cos(a), outer * math.sin(a))
            cr.set_source_rgba(*ACCENT, 0.6)
            cr.set_line_width(1.5 / s)
            cr.stroke()

        # Secteurs (familles d'appareils)
        for title, count, a0, a1 in self.sectors:
            r = self.r_max + 58
            cr.new_path()
            cr.arc(0, 0, r, a0 + 0.03, a1 - 0.03)
            cr.set_source_rgba(*ACCENT, 0.28)
            cr.set_line_width(2 / s)
            cr.stroke()
            mid = (a0 + a1) / 2
            lx, ly = (r + 22) * math.cos(mid), (r + 22) * math.sin(mid)
            lay = self._layout(cr, f"{title} · {count}", 10.5, mono=True, bold=True, spacing=1.2)
            tw, th = lay.get_pixel_size()
            self._show(cr, lay, lx, ly - th / 2, ACCENT, 0.75)

        # Internet → passerelle
        inet = (0.0, -(self.r_max + 118))
        cr.new_path()
        cr.set_dash([6 / s, 6 / s], -(t * 24) if animate else 0)
        cr.move_to(inet[0], inet[1] + 22)
        cr.line_to(center[0], center[1] - GW_R - 6)
        cr.set_source_rgba(*ACCENT, 0.5)
        cr.set_line_width(1.4 / s)
        cr.stroke()
        cr.set_dash([])
        self._glow(cr, inet[0], inet[1], 40, ACCENT, 0.22)
        cr.new_path()
        cr.arc(inet[0], inet[1], 19, 0, 2 * math.pi)
        cr.set_source_rgb(*SURFACE)
        cr.fill_preserve()
        cr.set_source_rgba(*ACCENT, 0.9)
        cr.set_line_width(1.6)
        cr.stroke()
        self._glyph(cr, "globe", inet[0], inet[1], 0.95)
        self._show(cr, self._layout(cr, "INTERNET", 10, mono=True, bold=True, spacing=2),
                   inet[0], inet[1] - 44, ACCENT)

        # Liens courbes + paquets animés
        for i, p in enumerate(self.world):
            if i == self.gw_idx:
                continue
            host = self.hosts[i]
            col = SEV_RGB.get(host.get("worst", "aucune"), MUTED)
            p = (center[0] + (p[0] - center[0]) * appear, center[1] + (p[1] - center[1]) * appear)
            ctrl = self._control(center, p)
            focus = i == self.hover or host["ip"] == self.selected_ip
            grad = cairo.LinearGradient(center[0], center[1], p[0], p[1])
            grad.add_color_stop_rgba(0, *ACCENT, 0.10 if not focus else 0.5)
            grad.add_color_stop_rgba(1, *col, 0.35 if not focus else 0.95)
            cr.new_path()
            cr.move_to(*center)
            cr.curve_to(*(center[0] + 2 / 3 * (ctrl[0] - center[0]), center[1] + 2 / 3 * (ctrl[1] - center[1])),
                        *(p[0] + 2 / 3 * (ctrl[0] - p[0]), p[1] + 2 / 3 * (ctrl[1] - p[1])), *p)
            cr.set_source(grad)
            cr.set_line_width((2.4 if focus else 1.3) / max(s, 0.6))
            cr.stroke()
            if animate and appear >= 1:
                speed = 0.35 if host.get("worst") in ("critique", "haute") else 0.18
                phase = (t * speed + i * 0.137) % 1.0
                bx, by = self._bezier_point(center, ctrl, p, phase)
                self._glow(cr, bx, by, 7, col, 0.55)
                cr.new_path()
                cr.arc(bx, by, 1.8, 0, 2 * math.pi)
                cr.set_source_rgba(*col, 0.95)
                cr.fill()

        # Passerelle (hexagone)
        if self.gw_idx is not None:
            gw = self.hosts[self.gw_idx]
            gcol = SEV_RGB.get(gw.get("worst", "aucune"), ACCENT) if gw.get("findings") else ACCENT
            self._glow(cr, *center, GW_R * 2.6, gcol, 0.30 + (0.08 * math.sin(t * 2) if animate else 0))
            cr.new_path()
            for k in range(6):
                a = math.pi / 6 + k * math.pi / 3
                (cr.move_to if k == 0 else cr.line_to)(center[0] + GW_R * math.cos(a), center[1] + GW_R * math.sin(a))
            cr.close_path()
            fill = cairo.LinearGradient(center[0], center[1] - GW_R, center[0], center[1] + GW_R)
            fill.add_color_stop_rgb(0, *SURFACE_2)
            fill.add_color_stop_rgb(1, *SURFACE)
            cr.set_source(fill)
            cr.fill_preserve()
            sel = gw["ip"] == self.selected_ip or self.hover == self.gw_idx
            cr.set_source_rgba(*gcol, 1)
            cr.set_line_width(3.0 if sel else 2.2)
            cr.stroke()
            self._glyph(cr, "routeur", center[0], center[1] + 1, 1.25)
            self._badge(cr, gw, center[0] + GW_R * 0.8, center[1] - GW_R * 0.75)
            self._card(cr, center[0], center[1] + GW_R + 12, "PASSERELLE", gw["ip"],
                       gw.get("vendor") or "", sel, title_color=ACCENT)

        # Appareils
        for i, p in enumerate(self.world):
            if i == self.gw_idx:
                continue
            host = self.hosts[i]
            sev = host.get("worst", "aucune")
            col = SEV_RGB.get(sev, MUTED)
            x = center[0] + (p[0] - center[0]) * appear
            y = center[1] + (p[1] - center[1]) * appear
            sel = host["ip"] == self.selected_ip
            hov = i == self.hover
            pulse = 0.5 + 0.5 * math.sin(t * 3 + i) if animate and sev == "critique" else 0.0
            self._glow(cr, x, y, NODE_R * (2.1 + 0.5 * pulse) + (6 if hov or sel else 0), col,
                       0.22 + 0.18 * pulse + (0.15 if hov or sel else 0))
            r = NODE_R + (3 if hov else 0)
            cr.new_path()
            cr.arc(x, y, r, 0, 2 * math.pi)
            fill = cairo.LinearGradient(x, y - r, x, y + r)
            fill.add_color_stop_rgb(0, *SURFACE_2)
            fill.add_color_stop_rgb(1, *SURFACE)
            cr.set_source(fill)
            cr.fill_preserve()
            cr.set_source_rgba(*col, 1)
            cr.set_line_width(2.6 if sel else 1.8)
            cr.stroke()
            if sel:
                cr.new_path()
                cr.set_dash([4, 4], -(t * 10) if animate else 0)
                cr.arc(x, y, r + 7, 0, 2 * math.pi)
                cr.set_source_rgba(*col, 0.8)
                cr.set_line_width(1.2)
                cr.stroke()
                cr.set_dash([])
            self._glyph(cr, host.get("type", "inconnu"), x, y)
            self._badge(cr, host, x + r * 0.74, y - r * 0.74)
            name = host.get("hostname") or host.get("vendor") or host.get("type_label", "")
            self._card(cr, x, y + r + 9, None, host["ip"], name, sel or hov)
        cr.restore()

    def _badge(self, cr, host, bx, by):
        n = len(host.get("findings", []))
        if not n:
            return
        col = SEV_RGB.get(host.get("worst", "aucune"), MUTED)
        cr.new_path()
        cr.arc(bx, by, 9, 0, 2 * math.pi)
        cr.set_source_rgb(*col)
        cr.fill_preserve()
        cr.set_source_rgb(*BG)
        cr.set_line_width(2)
        cr.stroke()
        lay = self._layout(cr, str(min(n, 99)), 9.5, bold=True)
        tw, th = lay.get_pixel_size()
        self._show(cr, lay, bx, by - th / 2, BG)

    def _card(self, cr, x, y, title, ip, name, focus, title_color=None):
        """Vignette d'étiquette sous un nœud : IP en chasse fixe, nom en dessous."""
        lines = []
        if title:
            lines.append((self._layout(cr, title, 9, mono=True, bold=True, spacing=1.5), title_color or MUTED))
        lines.append((self._layout(cr, shown(ip), 10.5, mono=True, bold=focus), TEXT))
        if name:
            lines.append((self._layout(cr, shown(name)[:24], 9.5), MUTED))
        widths = [lay.get_pixel_size()[0] for lay, _c in lines]
        heights = [lay.get_pixel_size()[1] for lay, _c in lines]
        cw, ch = max(widths) + 16, sum(heights) + 8
        self._rounded(cr, x - cw / 2, y, cw, ch, 6)
        cr.set_source_rgba(*SURFACE, 0.92 if focus else 0.78)
        cr.fill_preserve()
        cr.set_source_rgba(*(ACCENT if focus else MUTED), 0.45 if focus else 0.14)
        cr.set_line_width(1)
        cr.stroke()
        yy = y + 4
        for (lay, col), hgt in zip(lines, heights):
            self._show(cr, lay, x, yy, col)
            yy += hgt

    # ---------------------------------------------------------------- interactions
    def _set_hover(self, idx: int):
        if idx != self.hover:
            self.hover = idx
            self.set_cursor_from_name("pointer" if idx >= 0 else None)
            self.queue_draw()

    def _motion(self, _ctl, x, y):
        self._set_hover(self._hit(x, y))

    def _clicked(self, gesture, n_press, x, y):
        self.grab_focus()
        if n_press == 2 and self._hit(x, y) < 0:
            self.reset_view()
            return
        idx = self._hit(x, y)
        if idx >= 0:
            self.selected_ip = self.hosts[idx]["ip"]
            self.queue_draw()
            self.on_select(self.hosts[idx])

    def _scrolled(self, _ctl, _dx, dy):
        self.zoom(0.9 if dy > 0 else 1.1)
        return True

    def _dragged(self, _g, dx, dy):
        self.pan = [self._drag_origin[0] + dx, self._drag_origin[1] + dy]
        self.queue_draw()

    def _tooltip(self, _w, x, y, _kbd, tooltip):
        idx = self._hit(x, y)
        if idx < 0:
            return False
        h = self.hosts[idx]
        ports = ", ".join(f"{p['port']}/{p.get('service') or '?'}" for p in h.get("ports", [])[:8]) or "aucun"
        tooltip.set_text(shown(f"{h['ip']} — {h.get('type_label', '')}\n{h.get('vendor') or 'Fabricant inconnu'}"
                               + (f" · {h['os']}" if h.get("os") else "")
                               + f"\nPorts : {ports}\nVulnérabilités : {len(h.get('findings', []))}"))
        return True


class ScoreRing(Gtk.DrawingArea):
    """Jauge circulaire du score de sécurité (0–100) avec la note au centre."""

    COLORS = {"A": (0.204, 0.827, 0.600), "B": (0.204, 0.827, 0.600), "C": (0.984, 0.749, 0.141),
              "D": (0.984, 0.573, 0.235), "E": (0.957, 0.247, 0.369)}

    def __init__(self):
        super().__init__()
        self.score, self.grade = 0, "–"
        self.set_content_width(64)
        self.set_content_height(64)
        self.set_draw_func(self._draw)


    def set_score(self, score: int, grade: str):
        self.score, self.grade = int(score), grade
        self.update_property([Gtk.AccessibleProperty.LABEL], [f"Score de sécurité {score} sur 100, note {grade}"])
        self.queue_draw()

    def _draw(self, _a, cr, w, h):
        cx, cy, r = w / 2, h / 2, min(w, h) / 2 - 5
        col = self.COLORS.get(self.grade, MUTED)
        cr.set_line_width(5)
        cr.set_line_cap(cairo.LINE_CAP_ROUND)
        cr.new_path()
        cr.arc(cx, cy, r, 0, 2 * math.pi)
        cr.set_source_rgba(*MUTED, 0.15)
        cr.stroke()
        if self.score > 0:
            cr.new_path()
            cr.arc(cx, cy, r, -math.pi / 2, -math.pi / 2 + 2 * math.pi * self.score / 100)
            cr.set_source_rgb(*col)
            cr.stroke()
        lay = PangoCairo.create_layout(cr)
        fd = Pango.FontDescription.from_string("IBM Plex Sans Condensed SemiBold 10")
        fd.set_absolute_size(20 * Pango.SCALE)
        lay.set_font_description(fd)
        lay.set_text(self.grade, -1)
        tw, th = lay.get_pixel_size()
        cr.move_to(cx - tw / 2, cy - th / 2)
        cr.set_source_rgb(*col)
        PangoCairo.show_layout(cr, lay)

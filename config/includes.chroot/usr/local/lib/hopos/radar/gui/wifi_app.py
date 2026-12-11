"""hopOS Radar Wi-Fi : réseaux sans fil alentour, sécurité et occupation des canaux."""

from __future__ import annotations

import math
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Adw, GLib, Gtk, Pango, PangoCairo  # noqa: E402

from .. import wifi  # noqa: E402
from .common import MUTED_RGB, SERIES_RGB, SEV_RGB, clear, finding_row, label, pill, shown  # noqa: E402
from .mapview import ScoreRing  # noqa: E402
from .shell import ToolWindow, boxed_list, clamp, kpi, run, scrolled, section  # noqa: E402

APP_ID = "org.hopos.RadarWifi"
PALETTE = SERIES_RGB


def _signal_class(dbm: float) -> str:
    return "signal-good" if dbm >= -60 else "signal-mid" if dbm >= -75 else "signal-low"


class ChannelChart(Gtk.DrawingArea):
    """Occupation des canaux : une « cloche » par réseau, hauteur = puissance du signal."""

    def __init__(self, band: str):
        super().__init__()
        self.band = band
        self.nets: list[dict] = []
        self.set_content_height(300)
        self.set_hexpand(True)
        self.set_draw_func(self._draw)

    def set_networks(self, nets):
        self.nets = [n for n in nets if n["band"] == self.band and n["channel"]]
        self.queue_draw()

    def _draw(self, _a, cr, w, h):
        if self.band == "2,4 GHz":
            chans = list(range(1, 14))
        else:
            chans = sorted({n["channel"] for n in self.nets}) or [36, 40, 44, 48]
        pad_l, pad_b, pad_t = 44, 34, 16
        cw = (w - pad_l - 16) / max(1, (len(chans) + 1))
        x_of = {c: pad_l + cw * (i + 1) for i, c in enumerate(chans)}

        def y_of(dbm):
            return pad_t + (h - pad_t - pad_b) * (1 - (max(-95, min(-20, dbm)) + 95) / 75)
        layout = PangoCairo.create_layout(cr)
        layout.set_font_description(Pango.FontDescription.from_string("IBM Plex Mono 8"))
        cr.set_line_width(1)
        for dbm in (-30, -50, -70, -90):
            y = y_of(dbm)
            cr.set_source_rgba(*MUTED_RGB, 0.14)
            cr.move_to(pad_l, y)
            cr.line_to(w - 8, y)
            cr.stroke()
            cr.set_source_rgba(*MUTED_RGB, 0.8)
            layout.set_text(f"{dbm}", -1)
            cr.move_to(6, y - 7)
            PangoCairo.show_layout(cr, layout)
        for c, x in x_of.items():
            cr.set_source_rgba(*MUTED_RGB, 0.9 if c in (1, 6, 11) else 0.5)
            layout.set_text(str(c), -1)
            cr.move_to(x - layout.get_pixel_size()[0] / 2, h - pad_b + 8)
            PangoCairo.show_layout(cr, layout)
        if not self.nets:
            layout.set_font_description(Pango.FontDescription.from_string("IBM Plex Sans 10"))
            layout.set_text(f"Aucun réseau détecté sur la bande {self.band}"
                            + (" (carte Wi-Fi compatible ?)" if self.band != "2,4 GHz" else ""), -1)
            tw, th = layout.get_pixel_size()
            cr.set_source_rgba(*MUTED_RGB, 0.9)
            cr.move_to((w - tw) / 2, (h - pad_b) / 2 - th / 2)
            PangoCairo.show_layout(cr, layout)
            return
        span = 2 if self.band == "2,4 GHz" else 1  # largeur d'un canal 20 MHz (en pas de canal)
        for i, n in enumerate(sorted(self.nets, key=lambda n: n["signal"])):
            if n["channel"] not in x_of:
                continue
            r, g, b = SEV_RGB["critique"] if n.get("twin") else PALETTE[i % len(PALETTE)]
            x0 = x_of[n["channel"]]
            half = cw * span
            top = y_of(n["signal"])
            base = h - pad_b
            cr.new_path()
            cr.move_to(x0 - half, base)
            cr.curve_to(x0 - half * 0.45, base, x0 - half * 0.6, top, x0, top)
            cr.curve_to(x0 + half * 0.6, top, x0 + half * 0.45, base, x0 + half, base)
            cr.set_source_rgba(r, g, b, 0.16)
            cr.fill_preserve()
            cr.set_source_rgba(r, g, b, 0.95)
            cr.set_line_width(1.6)
            cr.stroke()
            layout.set_text((n["ssid"] or "(masqué)")[:18], -1)
            tw = layout.get_pixel_size()[0]
            cr.move_to(x0 - tw / 2, top - 16)
            PangoCairo.show_layout(cr, layout)


class WifiWindow(ToolWindow):
    def __init__(self, app):
        super().__init__(app, "hopOS Radar Wi-Fi", "Wi-Fi")
        self.result: dict | None = None
        self.busy = False
        self.scan_btn = Gtk.Button(label="Analyser")
        self.scan_btn.add_css_class("suggested-action")
        self.scan_btn.connect("clicked", lambda *_: self.scan())
        self.header.pack_end(self.scan_btn)
        self.auto = Gtk.Switch(valign=Gtk.Align.CENTER, active=True, tooltip_text="Nouvelle analyse toutes les 20 s")
        self.header.pack_end(self.auto)
        self.header.pack_end(label("Auto", ("muted",), mask=False))
        self.stack = Adw.ViewStack()
        self.header.set_title_widget(Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE))
        self.progress = Gtk.ProgressBar()
        self.progress.add_css_class("scan")
        self.view.add_top_bar(self.progress)
        self.progress.set_visible(False)

        # ---- Réseaux
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        page.add_css_class("tool-page")
        top = Gtk.Box(spacing=16)
        self.ring = ScoreRing()
        self.ring.set_size_request(120, 120)
        top.append(self.ring)
        kp = Gtk.Box(spacing=12, homogeneous=True, hexpand=True, valign=Gtk.Align.CENTER)
        b1, self.k_nets = kpi("—", "Réseaux")
        b2, self.k_open = kpi("—", "Ouverts")
        b3, self.k_wps = kpi("—", "WPS actif")
        b4, self.k_issues = kpi("—", "Constats")
        for b in (b1, b2, b3, b4):
            kp.append(b)
        top.append(kp)
        page.append(top)
        self.subtitle = label("Recherche des réseaux…", ("muted",), wrap=True)
        page.append(self.subtitle)
        self.search = Gtk.SearchEntry(placeholder_text="Filtrer (nom, BSSID, fabricant, sécurité)…")
        self.search.connect("search-changed", lambda *_: self._fill_networks())
        page.append(self.search)
        self.net_list = boxed_list()
        page.append(self.net_list)
        self.stack.add_titled_with_icon(scrolled(clamp(page, 1200)), "nets", "Réseaux", "network-wireless-symbolic")

        # ---- Canaux
        cpage = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        cpage.add_css_class("tool-page")
        cpage.append(section("Bande 2,4 GHz (canaux sans chevauchement : 1, 6 et 11)"))
        self.chart24 = ChannelChart("2,4 GHz")
        cpage.append(self.chart24)
        cpage.append(section("Bande 5 GHz"))
        self.chart5 = ChannelChart("5 GHz")
        cpage.append(self.chart5)
        self.advice = label("", ("muted",), wrap=True)
        cpage.append(self.advice)
        self.stack.add_titled_with_icon(scrolled(cpage), "chans", "Canaux", "view-continuous-symbolic")

        # ---- Constats
        fpage = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        fpage.add_css_class("tool-page")
        self.find_list = boxed_list()
        fpage.append(self.find_list)
        self.stack.add_titled_with_icon(scrolled(clamp(fpage)), "find", "Constats", "dialog-warning-symbolic")

        self.view.set_content(self.stack)
        self.scan()
        GLib.timeout_add_seconds(20, self._auto)

    def _auto(self):
        if self.auto.get_active() and not self.busy:
            self.scan(rescan=True, quiet=True)
        return True

    def _pulse(self):
        if self.busy:
            self.progress.pulse()
        return self.busy

    def scan(self, rescan=True, quiet=False):
        if self.busy:
            return
        self.busy = True
        self.scan_btn.set_sensitive(False)
        self.progress.set_visible(True)
        GLib.timeout_add(120, self._pulse)

        def work():
            try:
                res, err = wifi.scan(rescan=rescan), None
            except Exception as exc:  # noqa: BLE001
                res, err = None, str(exc)
            GLib.idle_add(lambda: (self._done(res, err, quiet), False)[1])
        threading.Thread(target=work, daemon=True).start()

    def _done(self, res, err, quiet):
        self.busy = False
        self.scan_btn.set_sensitive(True)
        self.progress.set_visible(False)
        if err:
            self.subtitle.set_label(err)
            if not quiet:
                self.toast(err)
            return
        self.result = res
        s = res["summary"]
        self.ring.set_score(s["score"], s["grade"])
        self.k_nets.set_label(str(s["networks"]))
        self.k_open.set_label(str(s["open"]))
        self.k_wps.set_label(str(s["wps"]))
        self.k_issues.set_label(str(sum(v for k, v in s["counts"].items() if k != "info")))
        self.subtitle.set_label(shown(f"Interface {res['iface']} · connecté à « {res['connected_ssid'] or '—'} » · "
                                      "écoute passive des balises, aucune trame émise vers les réseaux tiers."))
        self._fill_networks()
        self.chart24.set_networks(res["networks"])
        self.chart5.set_networks(res["networks"])
        ch = s.get("channels", {})
        best = min((1, 6, 11), key=lambda c: sum(v for k, v in ch.items() if abs(int(k) - c) < 5))
        self.advice.set_label(f"Conseil : en 2,4 GHz, le canal le moins encombré ici est le {best}. "
                              "Préférez la bande 5 GHz quand c'est possible.")
        clear(self.find_list)
        for f in res["findings"]:
            self.find_list.append(finding_row(f, f.get("port", "")))
        if not res["findings"]:
            self.find_list.append(Adw.ActionRow(title="Aucun problème détecté"))

    def _fill_networks(self):
        clear(self.net_list)
        if not self.result:
            return
        q = self.search.get_text().strip().lower()
        for n in self.result["networks"]:
            hay = f"{n['ssid']} {n['bssid']} {n['vendor']} {n['security']}".lower()
            if q and q not in hay:
                continue
            row = Adw.ExpanderRow()
            row.set_use_markup(False)
            row.set_title((n["ssid"] or "(réseau masqué)") + ("  — connecté" if n["connected"] else ""))
            row.set_subtitle(shown(f"{n['bssid']} · {n['vendor']} · canal {n['channel']} ({n['band']}, {n['width']})"))
            sig = label(f"{n['signal']:.0f} dBm", ("signal", _signal_class(n["signal"])), mask=False)
            sig.set_valign(Gtk.Align.CENTER)
            row.add_prefix(sig)
            sec = label(n["security"], ("tag", "bad" if n["level"] in ("critique", "haute") else
                                        "warn" if n["level"] == "moyenne" else "ok"), mask=False)
            sec.set_valign(Gtk.Align.CENTER)
            row.add_suffix(sec)
            if n["wps"] and not n["wps_locked"]:
                t = label("WPS", ("tag", "warn"), mask=False)
                t.set_valign(Gtk.Align.CENTER)
                row.add_suffix(t)
            if n.get("twin"):
                t = label("JUMEAU ?", ("tag", "bad"), mask=False)
                t.set_valign(Gtk.Align.CENTER)
                row.add_suffix(t)
            details = boxed_list()
            for k, v in (("Sécurité", n["security"]),
                         ("Chiffrement", ", ".join((n["rsn"] or n["wpa"] or {}).get("pairwise", [])) or "—"),
                         ("Authentification", ", ".join((n["rsn"] or n["wpa"] or {}).get("auth", [])) or "—"),
                         ("Protection des trames (PMF)", n["pmf"]),
                         ("WPS", ("verrouillé" if n["wps_locked"] else "actif") if n["wps"] else "absent"),
                         ("Fréquence", f"{n['freq']:.0f} MHz")):
                r = Adw.ActionRow(title=k, subtitle=v)
                r.set_use_markup(False)
                details.append(r)
            row.add_row(details)
            for f in n["findings"]:
                row.add_row(finding_row(f, ""))
            self.net_list.append(row)


def main(argv=None) -> int:
    return run(APP_ID, WifiWindow)

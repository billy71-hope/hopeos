"""hopOS Sentinelle : tableau de bord de la surveillance défensive du réseau."""

from __future__ import annotations

import time
from datetime import datetime

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from ..rules import SEVERITIES  # noqa: E402
from .common import EventStream, call, clear, label, pill, shown  # noqa: E402
from .shell import ToolWindow, boxed_list, clamp, kpi, run, scrolled, section  # noqa: E402

APP_ID = "org.hopos.Sentinelle"


def _ago(ts: float) -> str:
    d = time.time() - ts
    if d < 60:
        return "à l'instant"
    if d < 3600:
        return f"il y a {int(d // 60)} min"
    if d < 86400:
        return f"il y a {int(d // 3600)} h"
    return datetime.fromtimestamp(ts).strftime("%d/%m %H:%M")


class SentinelWindow(ToolWindow):
    def __init__(self, app):
        super().__init__(app, "hopOS Sentinelle", "Sentinelle")
        self.state: dict = {}
        self.filter_sev = "toutes"

        self.switch = Gtk.Switch(valign=Gtk.Align.CENTER, tooltip_text="Activer ou suspendre la surveillance")
        self.switch.connect("notify::active", self._toggle)
        self.header.pack_end(self.switch)
        self.header.pack_end(label("Surveillance", ("muted",), mask=False))
        self.add_menu([("Effacer l'historique des alertes", "clear", self._clear),
                       ("À propos de Sentinelle", "about", self._about)])

        self.stack = Adw.ViewStack()
        self.header.set_title_widget(Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE))

        # ---- page « Vue d'ensemble »
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        page.add_css_class("tool-page")
        self.hero = Gtk.Box(spacing=20)
        self.hero.add_css_class("hero")
        self.hero_icon = Gtk.Image(icon_name="security-high-symbolic", pixel_size=56)
        self.hero_icon.add_css_class("hero-icon")
        self.hero.append(self.hero_icon)
        txt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, valign=Gtk.Align.CENTER)
        self.hero_title = label("Connexion au service…", ("hero-title",), mask=False)
        self.hero_sub = label("", ("hero-sub",), wrap=True)
        txt.append(self.hero_title)
        txt.append(self.hero_sub)
        self.hero.append(txt)
        page.append(self.hero)

        grid = Gtk.Box(spacing=12, homogeneous=True)
        b1, self.k_devices = kpi("0", "Appareils connus")
        b2, self.k_new = kpi("0", "Non vérifiés")
        b3, self.k_alerts = kpi("0", "Alertes 24 h")
        b4, self.k_packets = kpi("0", "Trames analysées")
        for b in (b1, b2, b3, b4):
            grid.append(b)
        page.append(grid)

        page.append(section("Dernières alertes"))
        self.recent = boxed_list()
        page.append(self.recent)
        page.append(section("Ce que Sentinelle surveille"))
        watch = boxed_list()
        for icon, title, sub in (
                ("network-transmit-receive-symbolic", "Usurpation ARP (homme du milieu)",
                 "Une autre machine se fait passer pour la passerelle ou pour un hôte."),
                ("network-server-symbolic", "Serveur DHCP pirate", "Un appareil distribue de fausses adresses, passerelle ou DNS."),
                ("system-search-symbolic", "Balayages et scans", "Découverte ARP du réseau, scan de ports ou rafale de pings vers ce poste."),
                ("list-add-symbolic", "Nouveaux appareils", "Tout appareil inconnu qui rejoint le réseau après l'apprentissage.")):
            row = Adw.ActionRow(title=title, subtitle=sub)
            row.add_prefix(Gtk.Image(icon_name=icon))
            watch.append(row)
        page.append(watch)
        self.stack.add_titled_with_icon(scrolled(clamp(page)), "overview", "Vue d'ensemble", "security-high-symbolic")

        # ---- page « Alertes »
        apage = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        apage.add_css_class("tool-page")
        bar = Gtk.Box(spacing=8)
        bar.append(label("Gravité", ("muted",), mask=False))
        self.sev_dd = Gtk.DropDown.new_from_strings(["Toutes", "Critique", "Haute", "Moyenne", "Faible"])
        self.sev_dd.connect("notify::selected", lambda *_: self._fill_alerts())
        bar.append(self.sev_dd)
        apage.append(bar)
        self.alert_list = boxed_list()
        apage.append(self.alert_list)
        self.alert_empty = Adw.StatusPage(icon_name="emblem-ok-symbolic", title="Aucune alerte",
                                          description="Le réseau est calme.")
        apage.append(self.alert_empty)
        self.stack.add_titled_with_icon(scrolled(clamp(apage)), "alerts", "Alertes", "dialog-warning-symbolic")

        # ---- page « Appareils »
        dpage = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        dpage.add_css_class("tool-page")
        self.dev_search = Gtk.SearchEntry(placeholder_text="Rechercher (IP, MAC, fabricant, nom)…")
        self.dev_search.connect("search-changed", lambda *_: self._fill_devices())
        dpage.append(self.dev_search)
        self.dev_list = boxed_list()
        dpage.append(self.dev_list)
        self.stack.add_titled_with_icon(scrolled(clamp(dpage)), "devices", "Appareils", "computer-symbolic")

        self.view.set_content(self.stack)
        self._updating = False
        self.stream = EventStream(self._event, self._service_state)
        self.refresh()
        GLib.timeout_add_seconds(10, self._tick)

    # ---------------------------------------------------------------- données
    def refresh(self):
        call({"op": "sentinel_status"}, self._apply, self._down)

    def _tick(self):
        self.refresh()
        return True

    def _down(self, msg: str):
        self.hero.set_css_classes(["hero", "state-off"])
        self.hero_title.set_label("Service hopOS indisponible")
        self.hero_sub.set_label(f"{msg.rstrip('.')}. Démarrez-le : sudo systemctl start hopos-radar")

    def _service_state(self, up: bool):
        if up:
            self.refresh()

    def _event(self, ev: dict):
        kind = ev.get("event", "")
        if kind.startswith("sentinel_"):
            if kind == "sentinel_alert":
                a = ev.get("alert", {})
                self.toast(shown(f"⚠ {a.get('title', '')}"), 6)
            self.refresh()

    def _apply(self, st: dict):
        self.state = st
        self._updating = True
        self.switch.set_active(st.get("enabled", False))
        self._updating = False
        net = st.get("network") or {}
        alerts = st.get("alerts", [])
        recent = [a for a in alerts if time.time() - a["time"] < 86400]
        serious = [a for a in recent if a["severity"] in ("critique", "haute") and time.time() - a["time"] < 3600]
        devs = st.get("devices", [])
        if not st.get("enabled"):
            cls, icon, title = "state-off", "security-low-symbolic", "Surveillance suspendue"
            sub = "Activez l'interrupteur pour protéger ce réseau."
        elif not net:
            cls, icon, title, sub = "state-off", "network-offline-symbolic", "Aucun réseau", "En attente d'une connexion."
        elif serious:
            cls, icon = "state-alert", "dialog-warning-symbolic"
            title = f"{len(serious)} alerte(s) grave(s) dans la dernière heure"
            sub = serious[-1]["title"] + " — consultez l'onglet Alertes."
        elif st.get("learning"):
            left = int(st.get("learn_seconds", 120) - (time.time() - st.get("since", 0)))
            cls, icon, title = "state-learning", "content-loading-symbolic", "Apprentissage du réseau"
            sub = f"Sentinelle mémorise les appareils présents ({max(0, left)} s restantes)."
        elif st.get("running"):
            cls, icon, title = "state-ok", "security-high-symbolic", "Réseau sous surveillance"
            sub = "Aucune attaque détectée récemment."
        else:
            cls, icon, title, sub = "state-off", "dialog-error-symbolic", "Écoute interrompue", "Nouvelle tentative…"
        if net:
            sub += f"\n{net.get('label', '')} · {net.get('cidr', '')} · interface {net.get('iface', '')}"
            if st.get("running") and st.get("since"):
                sub += f" · depuis {datetime.fromtimestamp(st['since']).strftime('%H:%M')}"
        self.hero.set_css_classes(["hero", cls])
        self.hero_icon.set_from_icon_name(icon)
        self.hero_title.set_label(title)
        self.hero_sub.set_label(shown(sub))
        self.k_devices.set_label(str(len(devs)))
        self.k_new.set_label(str(sum(1 for d in devs if not d.get("approved"))))
        self.k_alerts.set_label(str(len(recent)))
        self.k_packets.set_label(f"{st.get('packets', 0):,}".replace(",", " "))
        clear(self.recent)
        for a in list(reversed(alerts))[:5]:
            self.recent.append(self._alert_row(a))
        if not alerts:
            self.recent.append(Adw.ActionRow(title="Aucune alerte enregistrée"))
        self._fill_alerts()
        self._fill_devices()

    def _alert_row(self, a: dict) -> Adw.ExpanderRow:
        row = Adw.ExpanderRow()
        row.set_use_markup(False)
        row.set_title(a["title"])
        row.set_subtitle(shown(f"{_ago(a['time'])} · {a.get('ip') or a.get('mac') or ''} · {a.get('network', '')}"))
        row.add_prefix(pill(a["severity"]))
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        body.add_css_class("finding-body")
        body.append(label(a["detail"], wrap=True))
        body.append(label("Que faire : " + a["fix"], ("fix",), wrap=True))
        body.append(label(datetime.fromtimestamp(a["time"]).strftime("%d/%m/%Y %H:%M:%S"), ("time",), mask=False))
        row.add_row(body)
        return row

    def _fill_alerts(self):
        clear(self.alert_list)
        sel = self.sev_dd.get_selected()
        want = None if sel == 0 else SEVERITIES[sel - 1]
        items = [a for a in reversed(self.state.get("alerts", [])) if want is None or a["severity"] == want]
        for a in items[:300]:
            self.alert_list.append(self._alert_row(a))
        self.alert_list.set_visible(bool(items))
        self.alert_empty.set_visible(not items)

    def _fill_devices(self):
        clear(self.dev_list)
        q = self.dev_search.get_text().strip().lower()
        for d in self.state.get("devices", []):
            hay = " ".join([d["mac"], d.get("vendor", ""), d.get("name", ""), d.get("hostname", ""), *d.get("ips", [])]).lower()
            if q and q not in hay:
                continue
            title = d.get("name") or d.get("hostname") or d.get("vendor") or "Appareil inconnu"
            row = Adw.ActionRow()
            row.set_use_markup(False)
            row.set_title(shown(title))
            row.set_subtitle(shown(f"{', '.join(d.get('ips', [])) or '—'} · {d['mac']} · {d.get('vendor', '')} · vu {_ago(d['last'])}"))
            tag = label("Connu" if d.get("approved") else "À vérifier",
                        ("tag", "ok" if d.get("approved") else "warn"), mask=False)
            tag.set_valign(Gtk.Align.CENTER)
            row.add_prefix(tag)
            if not d.get("approved"):
                btn = Gtk.Button(label="Marquer comme connu", valign=Gtk.Align.CENTER)
                btn.add_css_class("flat")
                btn.connect("clicked", lambda _b, m=d["mac"]: self._approve(m))
                row.add_suffix(btn)
            forget = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER, tooltip_text="Oublier cet appareil")
            forget.add_css_class("flat")
            forget.connect("clicked", lambda _b, m=d["mac"]: call({"op": "sentinel_forget", "mac": m},
                                                                  lambda _r: self.refresh(), self.toast))
            row.add_suffix(forget)
            self.dev_list.append(row)

    # ---------------------------------------------------------------- actions
    def _approve(self, mac: str):
        dlg = Adw.AlertDialog(heading="Appareil connu", body="Donnez-lui un nom (facultatif) :")
        entry = Gtk.Entry(placeholder_text="ex. Imprimante accueil", max_length=60)
        dlg.set_extra_child(entry)
        dlg.add_response("cancel", "Annuler")
        dlg.add_response("ok", "Enregistrer")
        dlg.set_response_appearance("ok", Adw.ResponseAppearance.SUGGESTED)

        def done(_d, resp):
            if resp == "ok":
                call({"op": "sentinel_approve", "mac": mac, "name": entry.get_text()},
                     lambda _r: self.refresh(), self.toast)
        dlg.connect("response", done)
        dlg.present(self)

    def _toggle(self, sw, _p):
        if self._updating:
            return
        call({"op": "sentinel_enable", "enabled": sw.get_active()}, lambda _r: self.refresh(), self.toast)

    def _clear(self):
        call({"op": "sentinel_clear"}, lambda _r: (self.toast("Historique effacé"), self.refresh()), self.toast)

    def _about(self):
        Adw.AboutDialog(application_name="hopOS Sentinelle", application_icon=APP_ID, version="1.0",
                        developer_name="hopOS", license_type=Gtk.License.GPL_3_0,
                        comments="Surveillance défensive et passive du réseau : usurpation ARP, DHCP pirate, "
                                 "scans et nouveaux appareils.").present(self)


def main(argv=None) -> int:
    return run(APP_ID, SentinelWindow)

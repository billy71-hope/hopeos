"""Application hopOS Radar : fenêtre principale, notifications et surveillance en arrière-plan."""

from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

from .. import APP_ID, VERSION  # noqa: E402
from ..report import render  # noqa: E402
from ..rules import SEVERITIES  # noqa: E402
from .authdialog import PROFILE_ORDER, AuthDialog  # noqa: E402
from .common import (TYPE_ICON, EventStream, action_row, call, clear, finding_row, human_date,  # noqa: E402
                     label, pill, safe_filename, shown, write_private)
from .mapview import NetworkMap, ScoreRing  # noqa: E402

CSS_PATH = Path(__file__).with_name("style.css")


class RadarWindow(Adw.ApplicationWindow):
    def __init__(self, app: "RadarApp"):
        super().__init__(application=app, title="hopOS Radar")
        self.app = app
        self.add_css_class("radar")
        self.set_default_size(1280, 820)
        self.scan: dict | None = None
        self.selected: dict | None = None

        self.toasts = Adw.ToastOverlay()
        self.set_content(self.toasts)
        view = Adw.ToolbarView()
        self.toasts.set_child(view)

        # -------- en-tête
        header = Adw.HeaderBar()
        brand = label("RADAR", ("brand",), mask=False)
        header.pack_start(brand)
        self.stack = Adw.ViewStack()
        switcher = Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)

        menu = Gio.Menu()
        menu.append("Exporter le rapport…", "win.export")
        menu.append("Autoriser ce réseau…", "win.authorize")
        menu.append("Révoquer l'autorisation de ce réseau", "win.revoke")
        menu.append("À propos de hopOS Radar", "win.about")
        header.pack_end(Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu,
                                       tooltip_text="Menu principal"))
        self.scan_btn = Gtk.Button(label="Lancer l'audit")
        self.scan_btn.add_css_class("suggested-action")
        self.scan_btn.add_css_class("scan-button")
        self.scan_btn.connect("clicked", self._scan_clicked)
        header.pack_end(self.scan_btn)
        self.profile_dd = Gtk.DropDown.new_from_strings(["Rapide", "Standard", "Approfondi"])
        self.profile_dd.set_selected(1)
        self.profile_dd.set_tooltip_text("Profil d'audit")
        header.pack_end(self.profile_dd)
        view.add_top_bar(header)

        self.banner = Adw.Banner()
        self.banner.connect("button-clicked", lambda *_: self.open_authorization())
        view.add_top_bar(self.banner)
        self.progress = Gtk.ProgressBar()
        self.progress.add_css_class("scan")
        self.progress.set_visible(False)
        view.add_top_bar(self.progress)

        # -------- contenu : pages + panneau de détail
        self.split = Adw.OverlaySplitView(sidebar_position=Gtk.PackType.END, show_sidebar=False,
                                          max_sidebar_width=420, min_sidebar_width=340)
        self.split.set_content(self.stack)
        self.detail_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.detail_box.add_css_class("detail")
        self.split.set_sidebar(self.detail_box)
        view.set_content(self.split)

        self._build_map_page()
        self.devices_page = self._page("devices", "Appareils", "computer-symbolic")
        self.vulns_page = self._page("vulns", "Vulnérabilités", "dialog-warning-symbolic")
        self.network_page = self._page("network", "Réseau", "network-workgroup-symbolic")
        self.history_page = self._page("history", "Historique", "document-open-recent-symbolic")

        # -------- barre d'état
        bar = Gtk.Box(spacing=24)
        bar.add_css_class("statusbar")
        self.st_service = label("Service : connexion…")
        self.st_network = label("")
        self.st_scan = label("")
        for w in (self.st_service, self.st_network, self.st_scan):
            bar.append(w)
        self.st_scan.set_hexpand(True)
        self.st_scan.set_xalign(1)
        view.add_bottom_bar(bar)

        for name, cb in (("export", self.export_report), ("authorize", lambda *_: self.open_authorization()),
                         ("revoke", self._revoke), ("about", self._about)):
            act = Gio.SimpleAction.new(name, None)
            act.connect("activate", lambda _a, _p, f=cb: f())
            self.add_action(act)
        self.refresh_all()

    # ------------------------------------------------------------------ pages
    def _page(self, name: str, title: str, icon: str) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage()
        self.stack.add_titled_with_icon(page, name, title, icon)
        return page

    def _build_map_page(self):
        overlay = Gtk.Overlay()
        self.map = NetworkMap(self.select_host)
        overlay.set_child(self.map)
        self.empty = Adw.StatusPage(icon_name="org.hopos.Radar", title="Aucun audit pour ce réseau",
                                    description="Lancez un audit pour cartographier les appareils, les ports "
                                                "ouverts et les vulnérabilités.")
        btn = Gtk.Button(label="Lancer l'audit", halign=Gtk.Align.CENTER)
        btn.add_css_class("suggested-action")
        btn.add_css_class("pill")
        btn.connect("clicked", self._scan_clicked)
        self.empty.set_child(btn)
        overlay.add_overlay(self.empty)
        # Zoom (bas droite)
        zoom = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, halign=Gtk.Align.END, valign=Gtk.Align.END,
                       margin_end=16, margin_bottom=16)
        zoom.add_css_class("map-zoom")
        zoom.add_css_class("linked")
        for icon, tip, cb in (("zoom-in-symbolic", "Zoomer", lambda *_: self.map.zoom(1.2)),
                              ("zoom-out-symbolic", "Dézoomer", lambda *_: self.map.zoom(1 / 1.2)),
                              ("zoom-fit-best-symbolic", "Recentrer (double-clic)", lambda *_: self.map.reset_view())):
            b = Gtk.Button(icon_name=icon, tooltip_text=tip)
            b.connect("clicked", cb)
            zoom.append(b)
        overlay.add_overlay(zoom)
        self.zoom_box = zoom

        # Synthèse (haut gauche)
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, halign=Gtk.Align.START,
                       valign=Gtk.Align.START, margin_start=16, margin_top=16)
        card.add_css_class("map-card")
        top = Gtk.Box(spacing=14)
        self.score_ring = ScoreRing()
        top.append(self.score_ring)
        titles = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, valign=Gtk.Align.CENTER, spacing=2)
        self.card_title = label("", ("map-card-title",))
        self.card_sub = label("", ("map-card-sub",))
        titles.append(self.card_title)
        titles.append(self.card_sub)
        top.append(titles)
        card.append(top)
        stats = Gtk.Box(spacing=8, homogeneous=True)
        self.card_stats = {}
        for key, text in (("hosts", "APPAREILS"), ("ports", "PORTS"), ("vulns", "VULNÉR.")):
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            box.add_css_class("map-stat")
            v = label("0", ("map-stat-value",), mask=False)
            box.append(v)
            box.append(label(text, ("map-stat-label",), mask=False))
            self.card_stats[key] = v
            stats.append(box)
        card.append(stats)
        sev_row = Gtk.Box(spacing=6)
        self.card_sev = {}
        for sev in ("critique", "haute", "moyenne", "faible"):
            p = pill(sev)
            self.card_sev[sev] = p
            sev_row.append(p)
        card.append(sev_row)
        overlay.add_overlay(card)
        self.map_card = card
        self.stack.add_titled_with_icon(overlay, "map", "Carte", "find-location-symbolic")

    def _update_map_card(self, scan):
        if not scan:
            return
        s, net = scan["summary"], scan.get("network", {})
        self.card_title.set_text(shown(net.get("label", "")))
        self.card_sub.set_text(shown(f"{net.get('cidr', '')} · {human_date(scan.get('started'))}"))
        self.score_ring.set_score(s["score"], s["grade"])
        total = sum(v for k, v in s["counts"].items() if k != "info")
        for key, val in (("hosts", s["host_count"]), ("ports", s["open_ports"]), ("vulns", total)):
            self.card_stats[key].set_text(str(val))
        labels = {"critique": "CRITIQUE", "haute": "HAUTE", "moyenne": "MOYENNE", "faible": "FAIBLE"}
        for sev, p in self.card_sev.items():
            n = s["counts"].get(sev, 0)
            p.set_text(f"{n} {labels[sev]}")
            p.set_opacity(1.0 if n else 0.35)

    # ------------------------------------------------------------------ état
    def refresh_all(self):
        call({"op": "status"}, self.apply_status, self._service_down)
        call({"op": "history"}, self.apply_history, lambda _m: None)

    def _service_down(self, msg: str):
        self.st_service.set_text("Service : indisponible")
        self.banner.set_title(msg)
        self.banner.set_button_label(None)
        self.banner.set_revealed(True)
        self.scan_btn.set_sensitive(False)

    def apply_status(self, st: dict):
        self.status = st
        net, auth, job = st.get("network"), st.get("authorization"), st.get("job")
        self.st_service.set_text("Service : actif" + ("" if st.get("privileged") else " (mode limité)"))
        if net:
            self.st_network.set_text(shown(f"{net['label']} · {net['address']} · passerelle {net['gateway']}"))
        else:
            self.st_network.set_text("Hors connexion")
        if not net:
            self.banner.set_title("Aucun réseau connecté.")
            self.banner.set_button_label(None)
            self.banner.set_revealed(True)
        elif not auth:
            self.banner.set_title(shown(f"Nouveau réseau « {net['label']} » : autorisation d'audit requise."))
            self.banner.set_button_label("Autoriser…")
            self.banner.set_revealed(True)
        else:
            self.banner.set_revealed(False)
        self.scan_btn.set_sensitive(bool(net and auth and not job))
        if auth and auth.get("profile") in PROFILE_ORDER and not job:
            self.profile_dd.set_selected(PROFILE_ORDER.index(auth["profile"]))
        self.set_scanning(job)
        if st.get("last_scan") and (not self.scan or self.scan.get("network", {}).get("net_id") != net["net_id"]):
            self.load_scan(st["last_scan"])
        elif not st.get("last_scan") and not self.scan:
            self.show_scan(None)

    def set_scanning(self, job: dict | None):
        running = job is not None
        self.progress.set_visible(running)
        self.map.set_scanning(running)
        self.scan_btn.set_label("Annuler l'audit" if running else "Lancer l'audit")
        self.scan_btn.set_sensitive(True if running else self.scan_btn.get_sensitive())
        if running:
            self.scan_btn.remove_css_class("suggested-action")
            self.scan_btn.add_css_class("destructive-action")
            self.progress.set_fraction(job.get("progress", 0) / 100)
            self.st_scan.set_text(f"{job.get('step', '')} {job.get('progress', 0)} %")
        else:
            self.scan_btn.remove_css_class("destructive-action")
            self.scan_btn.add_css_class("suggested-action")
        self.running = running

    def on_event(self, ev: dict):
        kind = ev.get("event")
        if kind in ("hello", "network", "authorized", "revoked"):
            self.refresh_all()
        elif kind == "scan_started":
            self.set_scanning(ev["job"])
        elif kind == "scan_progress":
            self.progress.set_fraction(ev["progress"] / 100)
            self.st_scan.set_text(f"{ev['step']} {ev['progress']} %")
        elif kind == "scan_done":
            self.set_scanning(None)
            self.st_scan.set_text("Audit terminé")
            self.load_scan(ev["id"])
            call({"op": "history"}, self.apply_history, lambda _m: None)
            self.refresh_all()
        elif kind in ("scan_failed", "scan_cancelled"):
            self.set_scanning(None)
            self.toast(ev.get("error", "Audit annulé."))
            self.refresh_all()

    def toast(self, text: str):
        t = Adw.Toast(title=GLib.markup_escape_text(shown(text)))
        self.toasts.add_toast(t)

    # ------------------------------------------------------------------ actions
    def _scan_clicked(self, *_):
        if getattr(self, "running", False):
            call({"op": "cancel"}, lambda _r: None, self.toast)
            return
        st = getattr(self, "status", {}) or {}
        if st.get("network") and not st.get("authorization"):
            self.open_authorization()
            return
        profile = PROFILE_ORDER[self.profile_dd.get_selected()]
        call({"op": "scan", "profile": profile}, lambda r: self.set_scanning(r["job"]), self.toast)

    def open_authorization(self):
        st = getattr(self, "status", {}) or {}
        if not st.get("network"):
            self.toast("Aucun réseau connecté.")
            return
        AuthDialog(st["network"], st.get("profiles", {}), self.refresh_all, self.toast).present(self)

    def _revoke(self):
        st = getattr(self, "status", {}) or {}
        net = st.get("network")
        if not net or not st.get("authorization"):
            self.toast("Ce réseau n'est pas autorisé.")
            return
        call({"op": "revoke", "net_id": net["net_id"]}, lambda _r: self.toast("Autorisation révoquée."), self.toast)

    def _about(self):
        about = Adw.AboutDialog(application_name="hopOS Radar", application_icon=APP_ID, version=VERSION,
                                developer_name="hopOS",
                                comments="Cartographie et audit de sécurité du réseau connecté.\n"
                                         "Réservé aux réseaux possédés ou couverts par une autorisation écrite.",
                                license_type=Gtk.License.CUSTOM,
                                license="Logiciel hopOS. Moteur de scan : Nmap (licence NPSL). "
                                        "Voir /usr/share/doc/hopos/CREDITS.md.")
        about.present(self)

    def load_scan(self, scan_id: str):
        call({"op": "get", "id": scan_id}, lambda r: self.show_scan(r["scan"]), self.toast, timeout=30)

    def export_report(self):
        if not self.scan:
            self.toast("Aucun audit à exporter.")
            return
        dialog = Gtk.FileDialog(title="Exporter le rapport d'audit")
        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        dialog.set_initial_name(f"audit-{safe_filename(self.scan['network'].get('label', ''))}-{stamp}.html")
        folder = _report_folder()
        if folder:
            dialog.set_initial_folder(Gio.File.new_for_path(str(folder)))

        def done(dlg, res):
            try:
                f = dlg.save_finish(res)
            except GLib.Error:
                return
            path = Path(f.get_path())
            import pwd, os  # noqa: E401
            author = pwd.getpwuid(os.getuid()).pw_gecos.split(",")[0] or pwd.getpwuid(os.getuid()).pw_name
            write_private(path, render(self.scan, author))
            self.toast(f"Rapport enregistré : {path.name}")
            Gio.AppInfo.launch_default_for_uri(f.get_uri(), None)
        dialog.save(self, None, done)

    # ------------------------------------------------------------------ affichage d'un audit
    def show_scan(self, scan: dict | None):
        self.scan = scan
        self.empty.set_visible(scan is None)
        for w in (self.zoom_box, self.map_card):
            w.set_visible(scan is not None)
        self._update_map_card(scan)
        hosts = scan.get("hosts", []) if scan else []
        self.map.set_data(hosts, scan.get("network", {}) if scan else {})
        self.split.set_show_sidebar(False)
        if scan:
            s = scan["summary"]
            self.st_scan.set_text(f"Dernier audit : {human_date(scan.get('started'))} · score {s['score']}/100")
        self._fill_devices(hosts)
        self._fill_vulns(scan)
        self._fill_network(scan)

    def _reset_page(self, page: Adw.PreferencesPage):
        group = page.get_first_child()
        # Adw.PreferencesPage : on retire tous les groupes ajoutés
        for g in list(getattr(page, "_groups", [])):
            page.remove(g)
        page._groups = []
        return group

    def _add_group(self, page, group):
        page.add(group)
        page._groups = getattr(page, "_groups", []) + [group]

    def _fill_devices(self, hosts):
        page = self.devices_page
        self._reset_page(page)
        if not hosts:
            g = Adw.PreferencesGroup(title="Appareils", description="Aucun audit disponible.")
            self._add_group(page, g)
            return
        g = Adw.PreferencesGroup(title=f"{len(hosts)} appareil(s)",
                                 description="Cliquez sur un appareil pour voir ses ports et ses vulnérabilités.")
        search = Gtk.SearchEntry(placeholder_text="Filtrer par adresse, fabricant, système, port…")
        search.set_margin_bottom(12)
        g.set_header_suffix(None)
        rows = []
        box = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        box.add_css_class("boxed-list")
        for h in hosts:
            title = h.get("hostname") or h["ip"]
            sub = " · ".join(x for x in (h["ip"] if h.get("hostname") else "", h.get("type_label"),
                                         h.get("vendor"), h.get("os")) if x)
            row = action_row(title, sub, activatable=True)
            row.add_prefix(Gtk.Image(icon_name=TYPE_ICON.get(h.get("type"), "dialog-question-symbolic")))
            n_ports = len(h.get("ports", []))
            row.add_suffix(label(f"{n_ports} port{'s' if n_ports > 1 else ''}", ("muted", "mono"), mask=False))
            row.add_suffix(pill(h.get("worst", "aucune")))
            row.connect("activated", lambda _r, host=h: self.select_host(host))
            haystack = " ".join([h["ip"], h.get("mac", ""), h.get("vendor", ""), h.get("os", ""),
                                 h.get("hostname", ""), h.get("type_label", "")]
                                + [f"{p['port']} {p.get('service', '')} {p.get('product', '')}" for p in h.get("ports", [])]).lower()
            rows.append((row, haystack))
            box.append(row)

        def filt(entry):
            q = entry.get_text().strip().lower()
            for row, hay in rows:
                row.set_visible(not q or q in hay)
        search.connect("search-changed", filt)
        wrap = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        wrap.append(search)
        wrap.append(box)
        g.add(wrap)
        self._add_group(page, g)

    def _fill_vulns(self, scan):
        page = self.vulns_page
        self._reset_page(page)
        if not scan:
            self._add_group(page, Adw.PreferencesGroup(title="Vulnérabilités", description="Aucun audit disponible."))
            return
        s = scan["summary"]
        kpis = Gtk.Box(spacing=12, homogeneous=True)
        for sev in ("critique", "haute", "moyenne", "faible"):
            k = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            k.add_css_class("kpi")
            k.append(label(str(s["counts"].get(sev, 0)), ("kpi-value",), mask=False))
            k.append(pill(sev))
            kpis.append(k)
        g = Adw.PreferencesGroup()
        g.add(kpis)
        self._add_group(page, g)
        items = [(f, "Réseau") for f in s.get("network_findings", [])]
        for h in scan["hosts"]:
            items += [(f, f"{h['ip']}" + (f" · {f['port']}" if f.get("port") else "")) for f in h.get("findings", [])]
        if not items:
            self._add_group(page, Adw.PreferencesGroup(title="Aucune vulnérabilité détectée",
                                                       description="Aucun constat sur le périmètre audité."))
            return
        for sev in SEVERITIES:
            sel = [(f, w) for f, w in items if f["severity"] == sev]
            if not sel:
                continue
            g = Adw.PreferencesGroup(title=f"{sev.capitalize()} ({len(sel)})")
            for f, where in sel:
                g.add(finding_row(f, where))
            self._add_group(page, g)

    def _fill_network(self, scan):
        page = self.network_page
        self._reset_page(page)
        st = getattr(self, "status", {}) or {}
        net = (scan or {}).get("network") or st.get("network") or {}
        if scan:
            s = scan["summary"]
            g = Adw.PreferencesGroup(title="Synthèse")
            box = Gtk.Box(spacing=12, homogeneous=True)
            for value, text, css in ((f"{s['grade']}", "NOTE", ("grade", f"grade-{s['grade']}")),
                                     (f"{s['score']}/100", "SCORE", ("kpi-value",)),
                                     (str(s["host_count"]), "APPAREILS", ("kpi-value",)),
                                     (str(s["open_ports"]), "Ports ouverts", ("kpi-value",))):
                k = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
                k.add_css_class("kpi")
                k.append(label(value, css, mask=False))
                k.append(label(text, ("kpi-label",), mask=False))
                box.append(k)
            g.add(box)
            self._add_group(page, g)
        if net:
            g = Adw.PreferencesGroup(title="Connexion")
            wifi = net.get("wifi") or {}
            rows = [("Nom", net.get("label")), ("Type", "Wi-Fi" if net.get("kind") == "wifi" else "Filaire"),
                    ("SSID", wifi.get("ssid")), ("Point d'accès (BSSID)", wifi.get("bssid")),
                    ("Canal", wifi.get("channel")), ("Signal", f"{wifi['signal']} %" if wifi.get("signal") else ""),
                    ("Sécurité Wi-Fi", wifi.get("security")), ("Interface", net.get("iface")),
                    ("Adresse du poste", net.get("address")), ("Sous-réseau", net.get("cidr")),
                    ("Passerelle", f"{net.get('gateway', '')} · {net.get('gateway_mac', '')}"),
                    ("Fabricant de la passerelle", net.get("gateway_vendor")),
                    ("Serveurs DNS", ", ".join(net.get("dns", [])))]
            for k, v in rows:
                if v:
                    g.add(action_row(k, v, mono_subtitle=True))
            self._add_group(page, g)
        if scan and scan["summary"].get("network_findings"):
            g = Adw.PreferencesGroup(title="Constats sur le réseau")
            for f in scan["summary"]["network_findings"]:
                g.add(finding_row(f, "Réseau"))
            self._add_group(page, g)
        auth = st.get("authorization")
        g = Adw.PreferencesGroup(title="Autorisation d'audit")
        if auth:
            g.add(action_row("Cadre", "Mon réseau" if auth.get("kind") == "personnel" else "Réseau d'un client"))
            g.add(action_row("Libellé", auth.get("label", "")))
            if auth.get("reference"):
                g.add(action_row("Référence", auth["reference"]))
            g.add(action_row("Accordée", f"{human_date(auth.get('granted_at'))} par {auth.get('granted_by', '')}"))
            g.add(action_row("Audit automatique", "Oui" if auth.get("autoscan") else "Non"))
            btn = Gtk.Button(label="Révoquer", valign=Gtk.Align.CENTER)
            btn.add_css_class("destructive-action")
            btn.connect("clicked", lambda *_: self._revoke())
            g.set_header_suffix(btn)
        else:
            g.set_description("Ce réseau n'est pas autorisé : aucun audit ne sera lancé.")
        self._add_group(page, g)

    def apply_history(self, reply: dict):
        page = self.history_page
        self._reset_page(page)
        items = reply.get("items", [])
        g = Adw.PreferencesGroup(title="Audits précédents",
                                 description="Les 200 derniers audits sont conservés sur ce poste.")
        if not items:
            g.set_description("Aucun audit pour le moment.")
        for it in items:
            c = it.get("counts", {})
            row = action_row(f"{it.get('network', '')} — {human_date(it.get('started'))}",
                             f"{it.get('cidr', '')} · {it.get('hosts', 0)} appareil(s) · score {it.get('score')}/100 · "
                             f"{c.get('critique', 0)} critique(s), {c.get('haute', 0)} haute(s) · profil {it.get('profile')}",
                             activatable=True)
            row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
            row.connect("activated", lambda _r, sid=it["id"]: (self.load_scan(sid),
                                                               self.stack.set_visible_child_name("map")))
            g.add(row)
        self._add_group(page, g)

    # ------------------------------------------------------------------ détail d'un appareil
    def select_host(self, host: dict):
        self.selected = host
        self.map.set_selected(host["ip"])
        clear(self.detail_box)
        head = Gtk.Box(spacing=12, margin_top=16, margin_start=16, margin_end=16, margin_bottom=8)
        head.append(Gtk.Image(icon_name=TYPE_ICON.get(host.get("type"), "dialog-question-symbolic"), pixel_size=32))
        titles = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, hexpand=True)
        titles.append(label(host.get("hostname") or host.get("type_label", ""), ("detail-title",), wrap=True))
        titles.append(label(host["ip"], ("detail-ip",), selectable=True))
        head.append(titles)
        close = Gtk.Button(icon_name="window-close-symbolic", valign=Gtk.Align.START, tooltip_text="Fermer")
        close.add_css_class("flat")
        close.connect("clicked", lambda *_: (self.split.set_show_sidebar(False), self.map.set_selected(None)))
        head.append(close)
        self.detail_box.append(head)

        page = Adw.PreferencesPage(vexpand=True)
        g = Adw.PreferencesGroup(title="Identité")
        for k, v in (("Type", host.get("type_label")), ("Adresse MAC", host.get("mac")),
                     ("Fabricant", host.get("vendor")),
                     ("Système", f"{host['os']} ({host.get('os_accuracy', 0)} %)" if host.get("os") else ""),
                     ("Rôle", "Passerelle du réseau" if host.get("is_gateway") else "")):
            if v:
                g.add(action_row(k, v, mono_subtitle=k == "Adresse MAC"))
        page.add(g)
        g = Adw.PreferencesGroup(title=f"Ports ouverts ({len(host.get('ports', []))})")
        if not host.get("ports"):
            g.set_description("Aucun port ouvert détecté.")
        for p in host.get("ports", []):
            detail = " ".join(x for x in (p.get("product"), p.get("version"), p.get("extrainfo")) if x)
            row = action_row(f"{p['port']}/{p['proto']}  ·  {p.get('service') or 'inconnu'}", detail or "Version non identifiée")
            if p.get("scripts", {}).get("http-title"):
                row.set_subtitle(shown((detail + " — " if detail else "") + p["scripts"]["http-title"].strip()[:120]))
            g.add(row)
        page.add(g)
        g = Adw.PreferencesGroup(title=f"Vulnérabilités ({len(host.get('findings', []))})")
        if not host.get("findings"):
            g.set_description("Aucun constat sur cet appareil.")
        for f in host.get("findings", []):
            g.add(finding_row(f))
        page.add(g)
        self.detail_box.append(page)
        self.split.set_show_sidebar(True)


def _report_folder() -> Path | None:
    home = Path.home()
    try:
        active = (home / ".local/share/hopos/active_mission").read_text().strip()
        mdir = home / "Missions" / active
        if active and mdir.is_dir():
            (mdir / "rapports").mkdir(mode=0o700, exist_ok=True)
            return mdir / "rapports"
    except OSError:
        pass
    docs = GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_DOCUMENTS)
    return Path(docs) if docs else home


class RadarApp(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
        self.window: RadarWindow | None = None
        self.stream: EventStream | None = None
        self.background = False

    def do_startup(self):
        Adw.Application.do_startup(self)
        Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)
        provider = Gtk.CssProvider()
        provider.load_from_path(str(CSS_PATH))
        # Au-dessus des thèmes personnels (~/.config/gtk-4.0) : l'identité hopOS reste lisible.
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), provider,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_USER + 1)
        for name, cb in (("show", lambda *_: self.show_window()),
                         ("authorize", lambda *_: self.show_window(authorize=True))):
            act = Gio.SimpleAction.new(name, None)
            act.connect("activate", cb)
            self.add_action(act)
        self.stream = EventStream(self.on_event, self.on_service_state)

    def do_command_line(self, cmdline):
        args = cmdline.get_arguments()[1:]
        if "--background" in args:
            if not self.background:
                self.background = True
                self.hold()  # reste actif sans fenêtre pour les notifications
        else:
            self.show_window()
        return 0

    def show_window(self, authorize: bool = False):
        if self.window is None:
            self.window = RadarWindow(self)
            self.window.connect("close-request", self._on_close)
        self.window.present()
        if authorize:
            GLib.timeout_add(600, lambda: (self.window and self.window.open_authorization(), False)[1])

    def _on_close(self, _win):
        self.window = None
        return False

    def on_service_state(self, up: bool):
        if self.window and not up:
            self.window._service_down("Service hopOS Radar indisponible : nouvelle tentative…")

    def on_event(self, ev: dict):
        kind = ev.get("event")
        if kind == "authorization_required":
            net = ev.get("network") or {}
            n = Gio.Notification.new("Nouveau réseau détecté")
            n.set_body(shown(f"« {net.get('label', '')} » ({net.get('cidr', '')}) : autorisez l'audit pour "
                             "cartographier le réseau et ses vulnérabilités."))
            n.set_icon(Gio.ThemedIcon.new(APP_ID))
            n.set_default_action("app.show")
            n.add_button("Autoriser…", "app.authorize")
            self.send_notification("auth", n)
        elif kind == "scan_done":
            s = ev.get("summary", {})
            c = s.get("counts", {})
            n = Gio.Notification.new(f"Audit terminé — {shown(ev.get('network', ''))}")
            n.set_body(f"{s.get('host_count', 0)} appareil(s) · {s.get('open_ports', 0)} port(s) ouvert(s) · "
                       f"{c.get('critique', 0)} critique(s), {c.get('haute', 0)} haute(s) · score {s.get('score')}/100")
            n.set_icon(Gio.ThemedIcon.new(APP_ID))
            n.set_default_action("app.show")
            if c.get("critique"):
                n.set_priority(Gio.NotificationPriority.HIGH)
            self.send_notification("scan", n)
        elif kind == "sentinel_alert":
            a = ev.get("alert", {})
            n = Gio.Notification.new(f"Sentinelle — {a.get('title', 'alerte')}")
            n.set_body(shown(a.get("detail", ""))[:300])
            n.set_icon(Gio.ThemedIcon.new("org.hopos.Sentinelle"))
            if a.get("severity") in ("critique", "haute"):
                n.set_priority(Gio.NotificationPriority.URGENT if a.get("severity") == "critique"
                               else Gio.NotificationPriority.HIGH)
            self.send_notification(f"sentinel-{a.get('id', '')}", n)
            if a.get("severity") == "critique":  # alerte grave : le tableau de bord s'ouvre
                import subprocess
                subprocess.Popen(["hopos-sentinelle"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        elif kind == "scan_failed":
            n = Gio.Notification.new("Audit interrompu")
            n.set_body(shown(ev.get("error", "")))
            self.send_notification("scan", n)
        if self.window:
            self.window.on_event(ev)


def main(argv: list[str]) -> int:
    return RadarApp().run(argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv))

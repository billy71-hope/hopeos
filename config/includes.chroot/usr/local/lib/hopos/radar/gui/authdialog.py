"""Fenêtre d'autorisation : affichée une seule fois par réseau, avant le premier audit."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

from .common import action_row, call, label, shown  # noqa: E402

PROFILE_ORDER = ["rapide", "standard", "approfondi"]


class AuthDialog(Adw.Dialog):
    def __init__(self, network: dict, profiles: dict, on_done, toast):
        super().__init__()
        self.net, self.on_done, self.toast = network, on_done, toast
        self.set_title("Autoriser l'audit de ce réseau")
        self.set_content_width(560)
        self.set_content_height(720)

        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        page = Adw.PreferencesPage()
        view.set_content(page)
        self.set_child(view)

        # Réseau détecté
        g = Adw.PreferencesGroup(title="Réseau détecté",
                                 description="L'audit portera uniquement sur ce sous-réseau.")
        wifi = network.get("wifi") or {}
        g.add(action_row("Nom", network.get("label", "")))
        g.add(action_row("Plage auditée", network.get("scan_range", ""), mono_subtitle=True))
        g.add(action_row("Passerelle", f"{network.get('gateway', '')}  ·  "
                         f"{network.get('gateway_vendor') or 'fabricant inconnu'}", mono_subtitle=True))
        if wifi:
            g.add(action_row("Sécurité Wi-Fi", wifi.get("security", "")))
        page.add(g)

        # Cadre
        g = Adw.PreferencesGroup(title="Cadre de l'audit")
        self.own = Gtk.CheckButton()
        self.client = Gtk.CheckButton(group=self.own)
        self.own.set_active(True)
        for btn, title, sub in ((self.own, "Mon réseau", "Réseau personnel ou de mon entreprise"),
                                (self.client, "Réseau d'un client", "Mission encadrée par un contrat ou un ordre de mission")):
            row = action_row(title, sub, activatable=True)
            row.add_prefix(btn)
            row.set_activatable_widget(btn)
            g.add(row)
            btn.connect("toggled", lambda *_: self._refresh())
        self.label_row = Adw.EntryRow(title="Nom du réseau ou du client")
        self.label_row.set_text(network.get("label", ""))
        self.ref_row = Adw.EntryRow(title="Référence du contrat / ordre de mission")
        for r in (self.label_row, self.ref_row):
            r.connect("changed", lambda *_: self._refresh())
            g.add(r)
        page.add(g)

        # Options
        g = Adw.PreferencesGroup(title="Options")
        self.profiles = profiles
        self.keys = [k for k in PROFILE_ORDER if k in profiles]
        self.profile_row = Adw.ComboRow(title="Profil d'audit")
        self.profile_row.set_model(Gtk.StringList.new([profiles[k]["label"] for k in self.keys]))
        self.profile_row.set_selected(self.keys.index("standard") if "standard" in self.keys else 0)
        self.profile_row.connect("notify::selected", self._profile_hint)
        self._profile_hint()
        self.profiles = profiles
        self.auto_row = Adw.SwitchRow(title="Audit automatique à chaque connexion",
                                      subtitle="Relance l'audit dès que vous vous reconnectez à ce réseau")
        self.auto_row.set_active(True)
        self.cve_row = Adw.SwitchRow(title="Rechercher les CVE en ligne (Vulners)",
                                     subtitle="Seuls les noms et versions des logiciels détectés sont envoyés ; "
                                              "à éviter si votre contrat l'interdit")
        for r in (self.profile_row, self.auto_row, self.cve_row):
            g.add(r)
        page.add(g)

        # Attestation
        g = Adw.PreferencesGroup()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        self.attest = Gtk.CheckButton()
        self.attest.set_child(label("J'atteste être propriétaire de ce réseau ou disposer d'une autorisation "
                                    "écrite de son propriétaire pour l'auditer.", wrap=True))
        self.attest.connect("toggled", lambda *_: self._refresh())
        box.append(self.attest)
        box.append(label("Un audit sans autorisation est une infraction pénale. Cette attestation, son auteur "
                         "et sa date sont inscrits au journal du poste.", ("legal-note",), wrap=True))
        self.ok = Gtk.Button(label="Autoriser et lancer l'audit")
        self.ok.add_css_class("suggested-action")
        self.ok.add_css_class("pill")
        self.ok.set_halign(Gtk.Align.CENTER)
        self.ok.connect("clicked", self._submit)
        box.append(self.ok)
        g.add(box)
        page.add(g)
        self._refresh()

    def _profile_hint(self, *_):
        key = getattr(self, "keys", PROFILE_ORDER)[self.profile_row.get_selected()]
        if hasattr(self, "profiles"):
            self.profile_row.set_subtitle(self.profiles[key]["hint"])

    def _refresh(self):
        need_ref = self.client.get_active()
        self.ref_row.set_visible(need_ref)
        ok = (self.attest.get_active() and bool(self.label_row.get_text().strip())
              and (not need_ref or bool(self.ref_row.get_text().strip())))
        self.ok.set_sensitive(ok)

    def _submit(self, _btn):
        self.ok.set_sensitive(False)
        payload = {
            "op": "authorize", "net_id": self.net["net_id"], "attest": True,
            "kind": "client" if self.client.get_active() else "personnel",
            "label": self.label_row.get_text().strip()[:80],
            "reference": self.ref_row.get_text().strip()[:120] if self.client.get_active() else "",
            "profile": self.keys[self.profile_row.get_selected()],
            "autoscan": self.auto_row.get_active(), "cve_online": self.cve_row.get_active(),
            "scan_now": True,
        }

        def ok(_reply):
            self.close()
            self.on_done()

        def err(msg):
            self.toast(shown(msg))
            self._refresh()
        call(payload, ok, err)

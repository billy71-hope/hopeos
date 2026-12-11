"""hopOS Bouclier : état de sécurité du poste, bouton panique, coupe-circuit, USB,
antivirus, verrouillage de proximité, journal scellé et durcissement."""

from __future__ import annotations

import json
import re

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

from hopos import common as C  # noqa: E402

from .base import (HoposWindow, admin, boxed_list, button, capture, clear, entry_row, hero, hopos,  # noqa: E402
                   hopos_json, label, quick, row, run_app, section, set_hero_state, tag)

APP_ID = "org.hopos.Bouclier"
GOOD = ("active", "actif", "ACTIF", "base prête", "FSS configuré", "installé")
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def _is_good(value: str) -> bool:
    return any(str(value).startswith(g) for g in GOOD)


class BouclierWindow(HoposWindow):
    def __init__(self, app):
        super().__init__(app, "hopOS Bouclier", "BOUCLIER")
        self.add_menu([("À propos", "about", self._about)])
        self.p_state = self.page("etat", "État", "security-high-symbolic")
        self.p_ks = self.page("coupe-circuit", "Coupe-circuit", "network-vpn-symbolic")
        self.p_usb = self.page("usb", "USB", "media-removable-symbolic")
        self.p_watch = self.page("surveillance", "Surveillance", "system-search-symbolic")
        self._build_state()
        self._build_ks()
        self._build_usb()
        self._build_watch()
        self.refresh()

    def refresh(self) -> None:
        self._load_state()
        self._load_ks()
        self._load_usb(False)
        self._load_watch()

    # ------------------------------------------------------------------ État
    def _build_state(self) -> None:
        box = self.p_state
        self.h_state, _i, self.h_title, self.h_sub = hero("security-high-symbolic")
        box.append(self.h_state)
        box.append(section("Bouton panique"))
        box.append(label("Vide le presse-papiers, ferme tous les coffres, purge les clés SSH/GPG, coupe le "
                         "réseau et la radio, puis verrouille l'écran. Raccourci global : Super+Maj+Échap.",
                         ("muted",), wrap=True, mask=False))
        bar = Gtk.Box(spacing=12)
        bar.add_css_class("action-bar")
        panic = button("Panique", self._panic, "panic", "dialog-warning-symbolic")
        bar.append(panic)
        bar.append(button("Panique + extinction", self._panic_off, "destructive-action", "system-shutdown-symbolic",
                          tooltip="Efface aussi les clés de chiffrement du disque de la mémoire"))
        bar.append(button("Rétablir le réseau", lambda: quick(self, hopos("panic", "--restore"), then=self.refresh),
                          icon="network-wired-symbolic"))
        box.append(bar)
        box.append(section("Protections du poste"))
        self.state_list = boxed_list()
        box.append(self.state_list)

    def _load_state(self) -> None:
        def ok(d):
            clear(self.state_list)
            d = d or {}
            bad = 0
            for k, v in d.items():
                r = row(k, str(v))
                good = _is_good(str(v)) or k == "Coffres ouverts"
                bad += 0 if good else 1
                r.add_prefix(Gtk.Image(icon_name="emblem-ok-symbolic" if good else "dialog-warning-symbolic"))
                self.state_list.append(r)
            set_hero_state(self.h_state, "ok" if bad == 0 else "learning" if bad <= 2 else "alert")
            self.h_title.set_text("Poste protégé" if bad == 0 else f"{bad} protection(s) inactive(s)")
            self.h_sub.set_text(f"Profil réseau : {C.get_profile()} · mode : {C.get_mode()}")
        hopos_json(["status"], ok, lambda e: self.toast(e))

    def _panic(self) -> None:
        self.confirm("Déclencher la panique ?", "Le réseau sera coupé, les coffres fermés et l'écran verrouillé.",
                     "Panique", lambda: quick(self, hopos("panic"), then=self.refresh), destructive=True)

    def _panic_off(self) -> None:
        self.confirm("Panique et extinction ?", "Le PC s'éteint immédiatement : tout travail non enregistré "
                     "est perdu.", "Éteindre", lambda: quick(self, hopos("panic", "--poweroff")), destructive=True)

    # ------------------------------------------------------------------ Coupe-circuit
    def _build_ks(self) -> None:
        box = self.p_ks
        self.h_ks, _i, self.ks_title, self.ks_sub = hero("network-vpn-symbolic")
        box.append(self.h_ks)
        box.append(label("Le coupe-circuit bloque tout trafic qui ne passe pas par le VPN ou Tor : si le tunnel "
                         "tombe, rien ne sort en clair.", ("muted",), wrap=True, mask=False))
        box.append(section("Options"))
        lst = boxed_list()
        self.ks_endpoint = entry_row("Serveur VPN (hôte:port/udp), facultatif")
        self.ks_tor = Adw.SwitchRow(title="Autoriser Tor", subtitle="Le trafic vers le réseau Tor est permis")
        self.ks_lan = Adw.SwitchRow(title="Autoriser le réseau local", subtitle="Imprimante, NAS, passerelle…")
        for w in (self.ks_endpoint, self.ks_tor, self.ks_lan):
            lst.append(w)
        box.append(lst)
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("action-bar")
        bar.append(button("Activer", lambda: self._ks("on"), "suggested-action", "changes-prevent-symbolic"))
        bar.append(button("Blocage total", lambda: self._ks("block"), "destructive-action", "action-unavailable-symbolic",
                          tooltip="Aucune connexion tant que vous ne désactivez pas"))
        bar.append(button("Désactiver", lambda: self._ks("off"), icon="changes-allow-symbolic"))
        box.append(bar)

    def _ks(self, action: str) -> None:
        args = ["hopos", "killswitch", action]
        if action == "on":
            ep = self.ks_endpoint.get_text().strip()
            if ep:
                if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}:\d{1,5}(/(udp|tcp))?", ep):
                    self.toast("Serveur VPN invalide (format hôte:port/udp).")
                    return
                args += ["--endpoint", ep]
            if self.ks_tor.get_active():
                args.append("--tor")
            if self.ks_lan.get_active():
                args.append("--lan")
        quick(self, admin(*args), then=self.refresh)

    def _load_ks(self) -> None:
        def ok(d):
            d = d or {}
            on = d.get("coupe-circuit") == "ACTIF"
            set_hero_state(self.h_ks, "ok" if on else "off")
            self.ks_title.set_text("Coupe-circuit ACTIF" if on else "Coupe-circuit inactif")
            self.ks_sub.set_text(f"Mode : {d.get('mode', '-')}")
        hopos_json(["killswitch", "status"], ok, lambda e: self.ks_sub.set_text(e))

    # ------------------------------------------------------------------ USB
    def _build_usb(self) -> None:
        box = self.p_usb
        box.append(label("USBGuard bloque tout nouveau périphérique USB (clé piégée, faux clavier « BadUSB ») "
                         "tant que vous ne l'avez pas autorisé.", ("muted",), wrap=True, mask=False))
        b = button("Lister les périphériques", lambda: self._load_usb(True), icon="view-refresh-symbolic",
                   tooltip="Peut demander votre mot de passe")
        b.set_halign(Gtk.Align.START)
        box.append(b)
        self.usb_list = boxed_list()
        box.append(self.usb_list)

    def _load_usb(self, privileged: bool) -> None:
        def show(rows):
            clear(self.usb_list)
            if not rows:
                self.usb_list.append(row("Aucun périphérique listé", icon="dialog-information-symbolic"))
            for r in rows or []:
                allowed = r.get("état") == "allow"
                w = row(r.get("nom") or "Périphérique sans nom", f"n° {r.get('id')} · {r.get('usb')}",
                        "media-removable-symbolic", mono=True)
                w.add_suffix(tag("AUTORISÉ" if allowed else "BLOQUÉ", "ok" if allowed else "bad"))
                if allowed:
                    w.add_suffix(button("Bloquer", lambda i=r["id"]: quick(
                        self, admin("hopos", "usb", "block", i), then=lambda: self._load_usb(True))))
                else:
                    w.add_suffix(button("Autoriser", lambda i=r["id"]: quick(
                        self, admin("hopos", "usb", "allow", i), then=lambda: self._load_usb(True)), "suggested-action"))
                self.usb_list.append(w)

        if not privileged:
            hopos_json(["usb", "list"], show, lambda _e: (clear(self.usb_list), self.usb_list.append(
                row("Liste protégée", "Cliquez sur « Lister les périphériques » (mot de passe demandé).",
                    "changes-prevent-symbolic"))))
            return

        def done(code, out, err):
            try:
                show(json.loads(out))
            except json.JSONDecodeError:
                self.toast((err.strip().splitlines() or [f"Échec (code {code})."])[-1])
        capture(admin("hopos", "--json", "usb", "list"), done)

    # ------------------------------------------------------------------ Surveillance
    def _build_watch(self) -> None:
        box = self.p_watch
        box.append(section("Antivirus temps réel"))
        lst = boxed_list()
        self.av = Adw.SwitchRow(title="Analyse des téléchargements et des clés USB",
                                subtitle="ClamAV : les fichiers infectés partent en quarantaine")
        self.av_handler = self.av.connect("notify::active", self._toggle_av)
        lst.append(self.av)
        box.append(lst)

        box.append(section("Verrouillage par proximité"))
        lst = boxed_list()
        self.prox_state = row("État", "…", "phone-symbolic")
        self.prox_mac = entry_row("Adresse Bluetooth du téléphone (AA:BB:CC:DD:EE:FF)")
        lst.append(self.prox_state)
        lst.append(self.prox_mac)
        box.append(lst)
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("action-bar")
        bar.append(button("Activer", self._prox_on, "suggested-action", "bluetooth-active-symbolic"))
        bar.append(button("Désactiver", lambda: quick(self, admin("hopos", "proximity", "disable"), then=self._load_watch)))
        box.append(bar)
        box.append(label("Appairez d'abord le téléphone dans les réglages Bluetooth. L'écran se verrouille "
                         "quand il ne répond plus pendant environ 20 secondes.", ("muted",), wrap=True, mask=False))

        box.append(section("Journal infalsifiable"))
        self.journal_list = boxed_list()
        box.append(self.journal_list)
        lst = boxed_list()
        self.journal_entry = entry_row("Ajouter une entrée (horodatée et chaînée)")
        lst.append(self.journal_entry)
        box.append(lst)
        self.journal_entry.connect("entry-activated", lambda *_: self._journal_add())
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("action-bar")
        bar.append(button("Ajouter", self._journal_add, icon="list-add-symbolic"))
        bar.append(button("Activer le scellement système (FSS)", lambda: self.run_output(
            "Scellement du journal système", admin("hopos", "fss-setup"),
            note="Notez la CLÉ DE VÉRIFICATION affichée ci-dessous hors de ce PC (papier, téléphone) : "
                 "elle n'est montrée qu'une fois."), icon="document-edit-symbolic"))
        box.append(bar)
        self.journal_recent = boxed_list()
        box.append(section("Dernières entrées"))
        box.append(self.journal_recent)

        box.append(section("Durcissement du système"))
        lst = boxed_list()
        r = row("hopos-harden", "Pare-feu, noyau, services bavards, core dumps, modules à risque, audit. "
                "Idempotent : peut être relancé sans risque.", "security-high-symbolic")
        r.add_suffix(button("Appliquer", lambda: self.run_output("Durcissement du système", admin("harden"),
                                                                 then=self.refresh), "suggested-action"))
        lst.append(r)
        box.append(lst)

    def _toggle_av(self, sw, _p) -> None:
        verb = ["enable", "--now"] if sw.get_active() else ["disable", "--now"]
        quick(self, ["systemctl", "--user", *verb, "hopos-av-watch.service"],
              "Antivirus temps réel " + ("activé." if sw.get_active() else "désactivé."))

    def _prox_on(self) -> None:
        mac = self.prox_mac.get_text().strip().upper()
        if not MAC_RE.fullmatch(mac):
            self.toast("Adresse Bluetooth invalide (format AA:BB:CC:DD:EE:FF).")
            return
        quick(self, admin("hopos", "proximity", "enable", mac), then=self._load_watch)

    def _journal_add(self) -> None:
        text = self.journal_entry.get_text().strip()
        if not text:
            return
        self.journal_entry.set_text("")
        quick(self, hopos("journal", "add", text[:2000]), "Entrée ajoutée au journal scellé.", self._load_watch)

    def _load_watch(self) -> None:
        def av(code, out, _err):
            self.av.handler_block(self.av_handler)
            self.av.set_active(out.strip() == "active")
            self.av.handler_unblock(self.av_handler)
        capture(["systemctl", "--user", "is-active", "hopos-av-watch.service"], av)
        capture(hopos("proximity", "status"),
                lambda c, o, e: self.prox_state.set_subtitle((o.strip() or e.strip() or "inactif")[:200]))

        def journal(d):
            clear(self.journal_list)
            for k, v in (d or {}).items():
                good = str(v).startswith("INTÈGRE")
                r = row(f"Journal {k}", str(v), "emblem-ok-symbolic" if good else "dialog-warning-symbolic")
                self.journal_list.append(r)
        hopos_json(["journal", "verify"], journal, lambda e: self.toast(e))

        clear(self.journal_recent)
        path = C.data_dir() / "journal.jsonl"
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[-15:]
        except OSError:
            lines = []
        if not lines:
            self.journal_recent.append(row("Journal vide", icon="dialog-information-symbolic"))
        for line in reversed(lines):
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            self.journal_recent.append(row(f"{e.get('event', '?')} — {e.get('detail', '')[:120]}",
                                           str(e.get("ts", ""))[:19].replace("T", " "), mono=True))

    def _about(self) -> None:
        Adw.AboutDialog(application_name="hopOS Bouclier", application_icon=APP_ID, developer_name="hopOS",
                        comments="Protection du poste : panique, coupe-circuit, USB, antivirus, "
                                 "proximité, journal scellé, durcissement.").present(self)


def main() -> int:
    return run_app(APP_ID, BouclierWindow)

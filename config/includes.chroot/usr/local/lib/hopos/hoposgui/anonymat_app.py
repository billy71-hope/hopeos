"""hopOS Anonymat : profils réseau, déguisement d'empreinte, DNS, rotation d'identité, mode furtif,
contrôle anti-fuite, navigateur jetable, portail captif et nettoyage des métadonnées."""

from __future__ import annotations

import re
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, Gtk  # noqa: E402

from hopos import common as C  # noqa: E402
from hopos import opsec as O  # noqa: E402
from hopos import vpn as V  # noqa: E402

from .base import (HoposWindow, admin, boxed_list, button, capture, clear, combo_row, combo_value, entry_row,  # noqa: E402
                   hero, hopos, hopos_json, label, quick, row, run_app, section, set_hero_state, spawn, tag)

APP_ID = "org.hopos.Anonymat"
SERVER_GUIDE = "/usr/share/doc/hopos/vpn-wireguard-serveur.html"
PROFILE_INFO = {
    "client": ("Chez un client", "Furtif, DNS local, empreinte Windows, pas de VPN imposé.", "network-workgroup-symbolic"),
    "maison": ("À la maison", "DNS chiffré, mises à jour et synchro horaire actives.", "user-home-symbolic"),
    "public": ("Réseau public", "Furtif, DNS chiffré, coupe-circuit VPN : rien ne sort en clair.", "network-wireless-symbolic"),
}
DISGUISE_LABELS = {"windows": "PC Windows", "imprimante": "Imprimante HP", "iphone": "iPhone", "linux": "PC Linux"}


class AnonymatWindow(HoposWindow):
    def __init__(self, app):
        super().__init__(app, "hopOS Anonymat", "ANONYMAT")
        self.add_menu([("À propos", "about", self._about)])
        self.p_profile = self.page("profil", "Profil", "network-workgroup-symbolic")
        self.p_vpn = self.page("vpn", "VPN", "network-vpn-symbolic")
        self.p_leak = self.page("fuites", "Anti-fuite", "security-medium-symbolic")
        self.p_id = self.page("identite", "Identité", "avatar-default-symbolic")
        self.p_tools = self.page("outils", "Outils", "web-browser-symbolic")
        self._build_profile()
        self._build_vpn()
        self._build_leak()
        self._build_identity()
        self._build_tools()
        self.refresh()

    def refresh(self) -> None:
        self._load_profile()
        self._load_vpn()
        self._load_leak()
        self._load_identity()

    # ------------------------------------------------------------------ Profil
    def _build_profile(self) -> None:
        box = self.p_profile
        self.h_prof, _i, self.prof_title, self.prof_sub = hero("network-workgroup-symbolic")
        box.append(self.h_prof)
        box.append(section("Choisir un profil"))
        lst = boxed_list()
        for key, (title, sub, icon) in PROFILE_INFO.items():
            r = row(title, sub, icon)
            r.add_suffix(button("Appliquer", lambda k=key: quick(self, admin("hopos", "profile", k),
                                                                   then=self.refresh), "suggested-action"))
            lst.append(r)
        box.append(lst)

        box.append(section("DNS"))
        lst = boxed_list()
        r = row("DNS chiffré", "Requêtes chiffrées (DNSCrypt) : le réseau ne voit pas les sites visités.",
                "channel-secure-symbolic")
        r.add_suffix(button("Activer", lambda: quick(self, admin("hopos", "dns", "chiffre"), then=self.refresh)))
        lst.append(r)
        r = row("DNS du réseau local", "Nécessaire pour résoudre les noms internes chez un client.",
                "network-server-symbolic")
        r.add_suffix(button("Activer", lambda: quick(self, admin("hopos", "dns", "local"), then=self.refresh)))
        lst.append(r)
        box.append(lst)

    def _load_profile(self) -> None:
        prof = C.get_profile()
        title, sub, _icon = PROFILE_INFO.get(prof, ("Standard", "Aucun profil appliqué depuis le démarrage.", ""))
        set_hero_state(self.h_prof, "ok" if prof in PROFILE_INFO else "off")
        self.prof_title.set_text(f"Profil : {title}")
        self.prof_sub.set_text(O.PROFILES.get(prof, sub) if hasattr(O, "PROFILES") else sub)

    # ------------------------------------------------------------------ VPN
    def _build_vpn(self) -> None:
        box = self.p_vpn
        self.h_vpn, _i, self.vpn_title, self.vpn_sub = hero("network-vpn-symbolic")
        box.append(self.h_vpn)

        box.append(section("Mes VPN"))
        self.vpn_list = boxed_list()
        box.append(self.vpn_list)

        box.append(section("Protection"))
        lst = boxed_list()
        self.vpn_auto = Adw.SwitchRow(title="Coupe-circuit automatique",
                                      subtitle="Dès qu'un VPN se connecte, tout trafic hors du tunnel est bloqué. "
                                               "Si le VPN tombe, rien ne sort en clair.")
        self.vpn_auto_handler = self.vpn_auto.connect("notify::active", self._toggle_vpn_auto)
        lst.append(self.vpn_auto)
        r = row("Vérifier l'absence de fuite", "IP, DNS, IPv6, WebRTC : à faire après chaque connexion",
                "security-medium-symbolic")
        r.add_suffix(button("Tester", lambda: (self.stack.set_visible_child_name("fuites"), self._load_leak())))
        lst.append(r)
        box.append(lst)

        box.append(section("Ajouter un VPN"))
        box.append(label("Importez le fichier fourni par votre fournisseur (Mullvad, Proton, IVPN…) ou par "
                         "votre propre serveur : WireGuard (.conf) ou OpenVPN (.ovpn). Votre mot de passe "
                         "système est demandé une seule fois, à l'import.", ("muted",), wrap=True, mask=False))
        lst = boxed_list()
        self.vpn_name = entry_row("Nom du VPN (ex. : maison, mullvad-paris)")
        lst.append(self.vpn_name)
        box.append(lst)
        zone = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        zone.add_css_class("drop-zone")
        zone.append(Gtk.Image(icon_name="network-vpn-symbolic", pixel_size=40))
        zone.append(label("Déposez ici un fichier .conf ou .ovpn", ("hero-sub",), xalign=0.5, mask=False))
        pick = button("Choisir un fichier…", self._vpn_choose, "suggested-action")
        pick.set_halign(Gtk.Align.CENTER)
        zone.append(pick)
        drop = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)
        drop.connect("drop", lambda _t, value, _x, _y: self._vpn_import(
            next((f.get_path() for f in value.get_files()), None)))
        drop.connect("enter", lambda *_: (zone.add_css_class("active"), Gdk.DragAction.COPY)[1])
        drop.connect("leave", lambda *_: zone.remove_css_class("active"))
        zone.add_controller(drop)
        box.append(zone)

        box.append(section("Votre propre serveur"))
        lst = boxed_list()
        r = row("Monter son serveur WireGuard", "Un petit serveur loué (VPS) ou une machine chez vous : guide pas à "
                "pas et script d'installation automatique.", "network-server-symbolic")
        r.add_suffix(button("Lire le guide", lambda: Gtk.FileLauncher.new(Gio.File.new_for_path(SERVER_GUIDE)).launch(
            self, None, None, None), icon="help-browser-symbolic"))
        lst.append(r)
        box.append(lst)

    def _load_vpn(self) -> None:
        def ok(d):
            d = d or {}
            clear(self.vpn_list)
            rows = d.get("vpn", [])
            self.vpn_auto.handler_block(self.vpn_auto_handler)
            self.vpn_auto.set_active(bool(d.get("auto")))
            self.vpn_auto.handler_unblock(self.vpn_auto_handler)
            active = [r for r in rows if r.get("actif")]
            set_hero_state(self.h_vpn, "ok" if active else "off")
            if active:
                a = active[0]
                self.vpn_title.set_text(f"Connecté : {a['nom']}")
                self.vpn_sub.set_text(f"{a['type'].capitalize()} · interface {a.get('interface') or '?'}"
                                      + (f" · adresse {a['adresse']}" if a.get("adresse") else ""))
            else:
                self.vpn_title.set_text("Aucun VPN connecté")
                self.vpn_sub.set_text("Votre trafic sort directement sur le réseau local. En Wi-Fi public, "
                                      "connectez un VPN.")
            if not rows:
                self.vpn_list.append(row("Aucun VPN pour l'instant", "Importez un fichier ci-dessous.",
                                         "dialog-information-symbolic"))
            for r in rows:
                w = row(r["nom"], f"{r['type']}" + (f" · {r['serveur']}" if r.get("serveur") else ""),
                        "network-vpn-symbolic")
                w.add_suffix(tag("CONNECTÉ" if r["actif"] else "DÉCONNECTÉ", "ok" if r["actif"] else "accent"))
                if r["actif"]:
                    w.add_suffix(button("Déconnecter", lambda n=r["uuid"]: quick(
                        self, hopos("vpn", "down", n), then=self.refresh)))
                else:
                    w.add_suffix(button("Connecter", lambda n=r["uuid"]: self._vpn_up(n), "suggested-action"))
                w.add_suffix(button("", lambda n=r["uuid"], t=r["nom"]: self.confirm(
                    f"Supprimer le VPN « {t} » ?", "Sa configuration et ses clés sont retirées de ce PC.",
                    "Supprimer", lambda: quick(self, hopos("vpn", "delete", n), then=self.refresh), destructive=True),
                    "destructive-action", "user-trash-symbolic", tooltip=f"Supprimer {r['nom']}"))
                self.vpn_list.append(w)
        hopos_json(["vpn", "list"], ok, lambda e: (self.vpn_title.set_text("VPN indisponible"),
                                                  self.vpn_sub.set_text(e)))

    def _vpn_up(self, uuid: str) -> None:
        self.toast("Connexion en cours… (un mot de passe peut être demandé par le réseau)", 3)
        quick(self, hopos("vpn", "up", uuid), then=self.refresh, timeout=120)

    def _toggle_vpn_auto(self, sw, _p) -> None:
        quick(self, admin("hopos", "vpn", "auto", "on" if sw.get_active() else "off"), then=self._load_vpn)

    def _vpn_choose(self) -> None:
        dlg = Gtk.FileDialog(title="Fichier VPN (.conf ou .ovpn)")
        filt = Gtk.FileFilter(name="Configurations VPN")
        for pat in ("*.conf", "*.ovpn"):
            filt.add_pattern(pat)
        store = Gio.ListStore.new(Gtk.FileFilter)
        store.append(filt)
        dlg.set_filters(store)

        def chosen(d, res):
            try:
                f = d.open_finish(res)
            except Exception:  # annulé par l'utilisateur
                return
            self._vpn_import(f.get_path())
        dlg.open(self, None, chosen)

    def _vpn_import(self, path: str | None) -> bool:
        if not path or not Path(path).is_file():
            self.toast("Fichier introuvable.")
            return False
        p = Path(path)
        if p.stat().st_size > V.MAX_CONF:
            self.toast("Fichier trop gros pour une configuration VPN (64 Ko max).")
            return False
        try:
            text = p.read_text(encoding="utf-8")
            kind = V._guess_type(text)
        except (OSError, UnicodeDecodeError, C.HoposError) as exc:
            self.toast(str(exc) if isinstance(exc, C.HoposError) else "Fichier illisible.")
            return False
        name = self.vpn_name.get_text().strip() or re.sub(r"[^A-Za-z0-9_-]", "-", p.stem).strip("-")[:32]
        if not V.VPN_NAME_RE.fullmatch(name):
            self.toast("Nom invalide : lettres, chiffres, « - » et « _ » (32 max).")
            return False
        self.vpn_name.set_text("")
        # Le contenu passe par l'entrée standard : jamais en argument (visible dans la liste des processus)
        quick(self, admin("hopos", "vpn", "import", "--file", "-", "--name", name, "--type", kind),
              f"VPN « {name} » importé. Cliquez sur « Connecter ».", self._load_vpn, stdin_text=text)
        return True

    # ------------------------------------------------------------------ Anti-fuite
    def _build_leak(self) -> None:
        box = self.p_leak
        self.h_leak, _i, self.leak_title, self.leak_sub = hero("security-medium-symbolic")
        box.append(self.h_leak)
        b = button("Relancer le contrôle", self._load_leak, "suggested-action", "view-refresh-symbolic")
        b.set_halign(Gtk.Align.START)
        box.append(b)
        box.append(section("Contrôles"))
        self.leak_list = boxed_list()
        box.append(self.leak_list)

    def _load_leak(self) -> None:
        self.leak_title.set_text("Contrôle en cours…")

        def ok(d):
            d = d or {}
            clear(self.leak_list)
            checks = d.get("controles", [])
            bad = [c for c in checks if not c.get("ok")]
            set_hero_state(self.h_leak, "ok" if not bad else "alert")
            self.leak_title.set_text("Aucune fuite détectée" if not bad else f"{len(bad)} fuite(s) possible(s)")
            self.leak_sub.set_text(f"Profil {d.get('profil', '?')} : IP, DNS, IPv6, MAC, WebRTC, mDNS, nom d'hôte.")
            for c in checks:
                r = row(c.get("nom", "?"), c.get("detail", ""),
                        "emblem-ok-symbolic" if c.get("ok") else "dialog-warning-symbolic")
                r.add_suffix(tag("OK" if c.get("ok") else "FUITE", "ok" if c.get("ok") else "bad"))
                self.leak_list.append(r)
        hopos_json(["leaktest"], ok, lambda e: self.leak_title.set_text(e))

    # ------------------------------------------------------------------ Identité
    def _build_identity(self) -> None:
        box = self.p_id
        box.append(section("Mode furtif"))
        lst = boxed_list()
        self.stealth_row = row("État", "…", "view-conceal-symbolic")
        lst.append(self.stealth_row)
        box.append(lst)
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("action-bar")
        bar.append(button("Activer", lambda: quick(self, admin("stealth", "on"), then=self._load_identity),
                          "suggested-action", "view-conceal-symbolic"))
        bar.append(button("Désactiver", lambda: quick(self, admin("stealth", "off"), then=self._load_identity),
                          icon="view-reveal-symbolic"))
        bar.append(button("Nouvelle identité maintenant", lambda: quick(self, admin("hopos", "rotate", "now"),
                                                                         then=self._load_identity),
                          icon="view-refresh-symbolic", tooltip="Nouvelles adresses MAC et nouveau nom d'hôte"))
        box.append(bar)

        box.append(section("Déguisement d'empreinte réseau"))
        box.append(label("Sur le réseau, votre PC se présente comme un autre type d'appareil "
                         "(TTL, nom d'hôte, constructeur de la carte, classe DHCP).", ("muted",), wrap=True, mask=False))
        lst = boxed_list()
        self.disguise = combo_row("Se faire passer pour", list(DISGUISE_LABELS.values()))
        lst.append(self.disguise)
        box.append(lst)
        b = button("Appliquer le déguisement", self._apply_disguise, "suggested-action")
        b.set_halign(Gtk.Align.END)
        box.append(b)

        box.append(section("Rotation automatique"))
        lst = boxed_list()
        self.interval = combo_row("Changer d'identité toutes les", ["30min", "1h", "2h", "6h", "12h"])
        self.interval.set_selected(2)
        lst.append(self.interval)
        box.append(lst)
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("action-bar")
        bar.append(button("Activer", lambda: quick(self, admin("hopos", "rotate", "enable", combo_value(self.interval))),
                          "suggested-action"))
        bar.append(button("Désactiver", lambda: quick(self, admin("hopos", "rotate", "disable"))))
        box.append(bar)
        box.append(label("Chaque rotation coupe brièvement le réseau.", ("muted",), mask=False))

    def _apply_disguise(self) -> None:
        kind = list(DISGUISE_LABELS)[self.disguise.get_selected()]
        quick(self, admin("hopos", "disguise", kind), then=self._load_identity)

    def _load_identity(self) -> None:
        capture([O.STEALTH, "status"], lambda c, o, e: self.stealth_row.set_subtitle(
            " · ".join(l.strip() for l in o.splitlines()[:2]) or e.strip() or "inconnu"))

    # ------------------------------------------------------------------ Outils
    def _build_tools(self) -> None:
        box = self.p_tools
        box.append(section("Navigation"))
        lst = boxed_list()
        r = row("Navigateur jetable", "Profil neuf en mémoire, bac à sable, détruit à la fermeture.",
                "web-browser-symbolic")
        r.add_suffix(button("Ouvrir", lambda: spawn(hopos("browser"))))
        r.add_suffix(button("Via Tor", lambda: spawn(hopos("browser", "--tor")), icon="security-high-symbolic"))
        lst.append(r)
        r = row("Portail captif", "Hôtel, gare, café : connexion au portail sans fuite vers des services tiers.",
                "network-wireless-acquiring-symbolic")
        r.add_suffix(button("Ouvrir", lambda: quick(self, hopos("portal"))))
        lst.append(r)
        box.append(lst)

        box.append(section("Nettoyer les métadonnées"))
        box.append(label("Supprime auteur, logiciel, coordonnées GPS, dates… des fichiers avant de les envoyer "
                         "(photos, PDF, documents Office). Les fichiers sont modifiés sur place.",
                         ("muted",), wrap=True, mask=False))
        zone = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        zone.add_css_class("drop-zone")
        zone.append(Gtk.Image(icon_name="document-send-symbolic", pixel_size=40))
        zone.append(label("Déposez des fichiers ici", ("hero-sub",), xalign=0.5, mask=False))
        pick = button("Choisir des fichiers…", self._choose_files, "suggested-action")
        pick.set_halign(Gtk.Align.CENTER)
        zone.append(pick)
        drop = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)
        drop.connect("drop", lambda _t, value, _x, _y: self._clean([f.get_path() for f in value.get_files()]))
        drop.connect("enter", lambda *_: (zone.add_css_class("active"), Gdk.DragAction.COPY)[1])
        drop.connect("leave", lambda *_: zone.remove_css_class("active"))
        zone.add_controller(drop)
        box.append(zone)

    def _choose_files(self) -> None:
        dlg = Gtk.FileDialog(title="Fichiers à nettoyer")
        dlg.open_multiple(self, None, self._chosen)

    def _chosen(self, dlg, res) -> None:
        try:
            files = dlg.open_multiple_finish(res)
        except Exception:  # annulé par l'utilisateur
            return
        self._clean([files.get_item(i).get_path() for i in range(files.get_n_items())])

    def _clean(self, paths: list[str | None]) -> bool:
        files = [p for p in paths if p and Path(p).is_file()]
        if not files:
            self.toast("Aucun fichier valide.")
            return False
        self.run_output("Nettoyage des métadonnées", hopos("clean", *files))
        return True

    def _about(self) -> None:
        Adw.AboutDialog(application_name="hopOS Anonymat", application_icon=APP_ID, developer_name="hopOS",
                        comments="Profils réseau, anti-fuite, identité et métadonnées.").present(self)


def main() -> int:
    return run_app(APP_ID, AnonymatWindow)

"""Centre de contrôle hopOS : lanceur de toutes les applications hopOS, apparence,
mises à jour, déverrouillage facial et connexion de hopAI."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, Gtk  # noqa: E402

from hopos import common as C  # noqa: E402

from .base import (HoposWindow, admin, boxed_list, button, capture, clear, hero, hopos, hopos_json, label,  # noqa: E402
                   quick, row, run_app, section, set_hero_state, spawn)

APP_ID = "org.hopos.Centre"

# (identifiant .desktop, catégorie) — l'ordre est celui de la grille
APPS = [
    ("hopos-guide.desktop", "Aide"),
    ("hopai.desktop", "Assistant"),
    ("org.hopos.Missions.desktop", "Pentest"),
    ("org.hopos.Arsenal.desktop", "Pentest"),
    ("org.hopos.Radar.desktop", "Réseau"),
    ("org.hopos.RadarWifi.desktop", "Réseau"),
    ("org.hopos.RadarWeb.desktop", "Réseau"),
    ("org.hopos.Trafic.desktop", "Réseau"),
    ("org.hopos.Sentinelle.desktop", "Défense"),
    ("org.hopos.Bouclier.desktop", "Défense"),
    ("org.hopos.Anonymat.desktop", "Défense"),
    ("org.hopos.Coffres.desktop", "Défense"),
    ("hopos-claude.desktop", "Outils"),
    ("hopos-browser.desktop", "Outils"),
    ("hopos-shortcuts.desktop", "Outils"),
    ("hopos-welcome.desktop", "Outils"),
    ("hopos-penpot.desktop", "Outils"),
    ("hopos-figma.desktop", "Outils"),
    ("hopos-notion.desktop", "Outils"),
]
TERMINAL = "hopos-terminal"  # choisit le terminal du bureau (GNOME ou XFCE)
GUIDE = "/usr/share/doc/hopos/guide-utilisateur.html"


class CentreWindow(HoposWindow):
    def __init__(self, app):
        super().__init__(app, "Centre de contrôle hopOS", "HOPOS")
        self.add_menu([("Guide d'utilisation", "guide", self._guide), ("À propos de hopOS", "about", self._about)])
        self.p_apps = self.page("applications", "Applications", "view-app-grid-symbolic")
        self.p_look = self.page("apparence", "Apparence", "preferences-desktop-appearance-symbolic")
        self.p_upd = self.page("mises-a-jour", "Mises à jour", "software-update-available-symbolic")
        self.p_acc = self.page("acces", "Accès et hopAI", "avatar-default-symbolic")
        self._build_apps()
        self._build_look()
        self._build_updates()
        self._build_access()
        self.refresh()

    def refresh(self) -> None:
        self._load_look()
        self._load_access()

    # ------------------------------------------------------------------ Applications
    def _build_apps(self) -> None:
        box = self.p_apps
        groups: dict[str, list[Gio.DesktopAppInfo]] = {}
        for desktop_id, cat in APPS:
            try:
                info = Gio.DesktopAppInfo.new(desktop_id)
            except TypeError:  # application absente : on ne l'affiche pas
                info = None
            if info is not None:
                groups.setdefault(cat, []).append(info)
        if not groups:
            box.append(Adw.StatusPage(icon_name="view-app-grid-symbolic", title="Aucune application hopOS trouvée",
                                      description="Les paquets hopOS ne semblent pas installés."))
        for cat, infos in groups.items():
            box.append(section(cat))
            flow = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, max_children_per_line=4, min_children_per_line=1,
                               column_spacing=12, row_spacing=12, homogeneous=True)
            flow.add_css_class("app-grid")
            for info in infos:
                tile = Gtk.Button(tooltip_text=info.get_description() or info.get_name())
                tile.add_css_class("app-tile")
                inner = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
                icon = Gtk.Image(gicon=info.get_icon(), pixel_size=48) if info.get_icon() else \
                    Gtk.Image(icon_name="application-x-executable", pixel_size=48)
                inner.append(icon)
                inner.append(label(info.get_name(), ("app-tile-name",), xalign=0.5, mask=False))
                desc = label(info.get_generic_name() or "", ("app-tile-desc",), xalign=0.5, wrap=True, mask=False)
                desc.set_justify(Gtk.Justification.CENTER)
                inner.append(desc)
                tile.set_child(inner)
                tile.update_property([Gtk.AccessibleProperty.LABEL], [f"Lancer {info.get_name()}"])
                tile.connect("clicked", lambda _b, i=info: self._launch(i))
                flow.append(tile)
            box.append(flow)

    def _launch(self, info: Gio.DesktopAppInfo) -> None:
        try:
            info.launch([], self.get_display().get_app_launch_context())
            self.toast(f"{info.get_name()} démarre…", 2)
        except Exception as exc:  # GLib.Error
            self.toast(f"Impossible de lancer {info.get_name()} : {exc}")

    # ------------------------------------------------------------------ Apparence
    def _build_look(self) -> None:
        box = self.p_look
        box.append(section("Ambiance"))
        lst = boxed_list()
        self.mode_row = Adw.ComboRow(title="Mode", subtitle="Fond d'écran, couleur d'accent du HUD et sons",
                                     model=Gtk.StringList.new(["Calme (cyan)", "Mission (ambre)", "Alerte (rouge)"]))
        self.mode_handler = self.mode_row.connect("notify::selected", self._set_mode)
        lst.append(self.mode_row)
        self.present_row = Adw.SwitchRow(title="Mode présentation",
                                         subtitle="Masque IP, MAC, noms d'hôtes et e-mails partout (écran partagé, démo)")
        self.present_handler = self.present_row.connect("notify::active", self._set_present)
        lst.append(self.present_row)
        self.sound_row = Adw.SwitchRow(title="Sons d'interface", subtitle="Capture, alerte, panique")
        self.sound_handler = self.sound_row.connect("notify::active", self._set_sound)
        lst.append(self.sound_row)
        self.hud_row = row("HUD du bureau", "Widgets Conky : réseau, mission, profil", "video-display-symbolic")
        self.hud_row.add_suffix(button("Relancer", lambda: spawn(["hopos-hud"])))
        lst.append(self.hud_row)
        box.append(lst)

    def _load_look(self) -> None:
        for r, h in ((self.mode_row, self.mode_handler), (self.present_row, self.present_handler),
                     (self.sound_row, self.sound_handler)):
            r.handler_block(h)
        self.mode_row.set_selected(list(C.MODES).index(C.get_mode()))
        self.present_row.set_active(C.presentation_on())
        self.sound_row.set_active(not (C.config_dir() / "muted").exists())
        for r, h in ((self.mode_row, self.mode_handler), (self.present_row, self.present_handler),
                     (self.sound_row, self.sound_handler)):
            r.handler_unblock(h)

    def _set_mode(self, r, _p) -> None:
        quick(self, hopos("mode", C.MODES[r.get_selected()]))

    def _set_present(self, r, _p) -> None:
        quick(self, hopos("present", "on" if r.get_active() else "off"),
              "Mode présentation " + ("activé." if r.get_active() else "désactivé."))

    def _set_sound(self, r, _p) -> None:
        flag = C.config_dir() / "muted"
        if r.get_active():
            flag.unlink(missing_ok=True)
            spawn(hopos("sound", "capture"))
        else:
            C.write_private(flag, "1\n")

    # ------------------------------------------------------------------ Mises à jour
    def _build_updates(self) -> None:
        box = self.p_upd
        self.h_upd, _i, self.upd_title, self.upd_sub = hero("software-update-available-symbolic")
        box.append(self.h_upd)
        self.upd_title.set_text("Mises à jour")
        self.upd_sub.set_text("Système Kali, outils, et paquets hopOS depuis le dépôt signé hopos-updates. "
                              "Bloquées automatiquement en profil client ou pendant une mission (discrétion).")
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("action-bar")
        bar.append(button("Rechercher", self._check, icon="system-search-symbolic"))
        bar.append(button("Tout mettre à jour", self._update, "suggested-action", "software-update-available-symbolic"))
        box.append(bar)
        self.upd_list = boxed_list()
        box.append(section("Disponible"))
        box.append(self.upd_list)
        self.upd_force = Adw.SwitchRow(title="Forcer pendant une mission ou en profil client",
                                       subtitle="Le trafic de mise à jour peut révéler votre présence sur le réseau")
        lst = boxed_list()
        lst.append(self.upd_force)
        box.append(section("Options"))
        box.append(lst)

    def _check(self) -> None:
        self.upd_title.set_text("Recherche en cours…")
        set_hero_state(self.h_upd, "learning")

        def ok(d):
            clear(self.upd_list)
            d = d or {}
            n = int(d.get("paquets à mettre à jour", 0) or 0)
            sec = int(d.get("dont sécurité", 0) or 0)
            set_hero_state(self.h_upd, "alert" if sec else "learning" if n else "ok")
            self.upd_title.set_text(f"{n} mise(s) à jour, dont {sec} de sécurité" if n else "Système à jour")
            for k, v in d.items():
                self.upd_list.append(row(k[:1].upper() + k[1:], str(v)))
        hopos_json(["update", "--check"], ok, lambda e: self.upd_title.set_text(e), timeout=180)

    def _update(self) -> None:
        args = ["hopos", "update"] + (["--force"] if self.upd_force.get_active() else [])
        self.confirm("Mettre à jour hopOS ?", "Contrôle d'intégrité, système, outils, paquets hopOS, puis "
                     "nouvelle base d'intégrité. Cela peut durer longtemps ; gardez le PC branché.",
                     "Mettre à jour", lambda: self.run_output("Mise à jour de hopOS", admin(*args), then=self._check))

    # ------------------------------------------------------------------ Accès et hopAI
    def _build_access(self) -> None:
        box = self.p_acc
        box.append(section("hopAI et abonnement Claude"))
        lst = boxed_list()
        self.hopai_row = row("Connexion", "…", "hopai")
        lst.append(self.hopai_row)
        box.append(lst)
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("action-bar")
        bar.append(button("Se connecter", lambda: spawn([TERMINAL, "--titre", "Connexion de hopAI", "--garder",
                                                          "--", "hopai", "--login"]), "suggested-action",
                          "system-users-symbolic", tooltip="Ouvre le navigateur puis demande le jeton (saisie masquée)"))
        bar.append(button("Nouvelle conversation", lambda: quick(self, ["hopai", "--reset"], "Contexte de hopAI effacé.")))
        bar.append(button("Se déconnecter", lambda: self.confirm(
            "Déconnecter hopAI ?", "Le jeton enregistré est supprimé de ce PC.", "Déconnecter",
            lambda: quick(self, ["hopai", "--logout"], then=self._load_access), destructive=True)))
        box.append(bar)

        box.append(section("Déverrouillage facial"))
        box.append(label("Votre visage déverrouille l'écran et la session uniquement, jamais sudo, su ni SSH. "
                         "Le mot de passe reste toujours possible.", ("muted",), wrap=True, mask=False))
        lst = boxed_list()
        self.face_row = row("État", "…", "camera-web-symbolic")
        lst.append(self.face_row)
        box.append(lst)
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("action-bar")
        bar.append(button("Enregistrer mon visage", lambda: self.run_output(
            "Enregistrement du visage", admin("face", "enroll"), then=self._load_access,
            note="Placez-vous face à la caméra, bien éclairé, seul dans le champ, et bougez légèrement la tête "
                 "pendant une dizaine de secondes."), "suggested-action", "camera-web-symbolic"))
        bar.append(button("Tester", lambda: self.run_output("Test de reconnaissance", admin("face", "test"))))
        bar.append(button("Supprimer", lambda: self.confirm(
            "Supprimer vos données faciales ?", "Le déverrouillage facial sera désactivé pour votre compte.",
            "Supprimer", lambda: quick(self, admin("face", "remove"), then=self._load_access), destructive=True)))
        box.append(bar)

    def _load_access(self) -> None:
        capture(["hopai", "--status"], lambda c, o, e: self.hopai_row.set_subtitle(
            (o.strip() or e.strip() or "inconnu").splitlines()[-1][:200]), timeout=30)
        capture(["/usr/local/sbin/hopos-face", "status"], lambda c, o, e: self.face_row.set_subtitle(
            " · ".join(l.strip() for l in o.splitlines() if l.strip())[:240] or e.strip() or "inconnu"))

    def _guide(self) -> None:
        Gtk.FileLauncher.new(Gio.File.new_for_path(GUIDE)).launch(self, None, None, None)

    def _about(self) -> None:
        Adw.AboutDialog(application_name="hopOS", application_icon="hopos", version="1.0.0",
                        developer_name="hopOS",
                        comments="Système de pentester basé sur Kali Linux, avec l'assistant hopAI.").present(self)


def main() -> int:
    return run_app(APP_ID, CentreWindow)

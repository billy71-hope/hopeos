"""hopOS Coffres : dossiers chiffrés (gocryptfs, AES-256-GCM) — créer, ouvrir, fermer, détruire."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

from hopos import common as C  # noqa: E402
from hopos import mission as M  # noqa: E402
from hopos import security as S  # noqa: E402

from .base import (HoposWindow, boxed_list, button, clear, entry_row, hero, hopos, label, open_path,  # noqa: E402
                   quick, row, run_app, section, set_hero_state, tag)

APP_ID = "org.hopos.Coffres"


class CoffresWindow(HoposWindow):
    def __init__(self, app):
        super().__init__(app, "hopOS Coffres", "COFFRES", (980, 760))
        self.add_menu([("À propos", "about", self._about)])
        self.p = self.page("coffres", "Coffres", "changes-prevent-symbolic")
        self.refresh()

    def refresh(self) -> None:
        box = self.p
        clear(box)
        vaults = S.vault_list()
        opened = [v for v in vaults if v["ouvert"]]
        h, _i, title, sub = hero("changes-prevent-symbolic")
        set_hero_state(h, "learning" if opened else "ok")
        title.set_text(f"{len(opened)} coffre(s) ouvert(s) sur {len(vaults)}" if vaults else "Aucun coffre")
        sub.set_text("Un coffre ouvert est lisible par vos applications ; il se referme seul après 60 minutes "
                     "d'inactivité, et à la panique.")
        box.append(h)

        box.append(section("Nouveau coffre"))
        lst = boxed_list()
        name = entry_row("Nom (lettres, chiffres, - et _)")
        lst.append(name)
        box.append(lst)

        def create():
            n = name.get_text().strip()
            if not C.NAME_RE.fullmatch(n):
                self.toast("Nom invalide : lettres, chiffres, « - » et « _ » uniquement (48 max).")
                return
            self.run_output(f"Création du coffre {n}", hopos("vault", "create", n), then=self.refresh,
                            note="Une fenêtre va vous demander le mot de passe (deux fois). Choisissez une phrase "
                                 "longue : sans elle, le contenu est irrécupérable.")
        name.connect("entry-activated", lambda *_: create())
        b = button("Créer", create, "suggested-action", "list-add-symbolic")
        b.set_halign(Gtk.Align.END)
        box.append(b)

        box.append(section("Mes coffres"))
        lst = boxed_list()
        if not vaults:
            lst.append(row("Aucun coffre pour l'instant", icon="dialog-information-symbolic"))
        active = M.active_name()
        for v in vaults:
            n = v["nom"]
            _c, mnt = S._vault_paths(n)
            r = row(n, str(mnt) if v["ouvert"] else "chiffré",
                    "changes-allow-symbolic" if v["ouvert"] else "changes-prevent-symbolic", mono=v["ouvert"])
            if n == active:
                r.add_suffix(tag("MISSION", "accent"))
            if v["ouvert"]:
                r.add_suffix(button("Parcourir", lambda p=mnt: open_path(p), icon="folder-open-symbolic"))
                r.add_suffix(button("Fermer", lambda x=n: quick(self, hopos("vault", "close", x), then=self.refresh)))
            else:
                r.add_suffix(button("Ouvrir", lambda x=n: self._open(x), "suggested-action"))
            r.add_suffix(button("", lambda x=n: self._destroy(x), "destructive-action", "user-trash-symbolic",
                                tooltip=f"Détruire définitivement {n}"))
            lst.append(r)
        box.append(lst)

    def _open(self, n: str) -> None:
        self.toast("Saisissez le mot de passe dans la fenêtre qui s'ouvre…")
        quick(self, hopos("vault", "open", n), f"Coffre {n} ouvert.", self.refresh)

    def _destroy(self, n: str) -> None:
        self.confirm(f"Détruire « {n} » ?", "La clé maîtresse est écrasée : le contenu devient illisible pour "
                     "toujours, même avec le mot de passe. Retapez le nom du coffre pour confirmer.",
                     "Détruire définitivement",
                     lambda: quick(self, hopos("vault", "destroy", n, "--yes"), then=self.refresh),
                     destructive=True, typed=n)

    def _about(self) -> None:
        Adw.AboutDialog(application_name="hopOS Coffres", application_icon=APP_ID, developer_name="hopOS",
                        comments="Dossiers chiffrés gocryptfs (AES-256-GCM) avec fermeture automatique.").present(self)


def main() -> int:
    return run_app(APP_ID, CoffresWindow)

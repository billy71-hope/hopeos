"""hopOS Missions : tableau de bord des missions de pentest (périmètre, notes, preuves,
identifiants, checklists, planification, labos). Pilote `hopos mission|note|evidence|creds|…`."""

from __future__ import annotations

import json
import re
import shlex
from datetime import datetime, timedelta
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

from hopos import common as C  # noqa: E402
from hopos import mission as M  # noqa: E402
from hopos import security as S  # noqa: E402

from .base import (HoposWindow, admin, boxed_list, button, capture, clear, combo_row, combo_value,  # noqa: E402
                   entry_row, hero, hopos, hopos_json, kpi, label, open_path, quick, row, run_app,
                   section, set_hero_state, shown, tag)

APP_ID = "org.hopos.Missions"
CHECK_RE = re.compile(r"^- \[( |x)\] (.*)$")


class MissionsWindow(HoposWindow):
    def __init__(self, app):
        super().__init__(app, "hopOS Missions", "MISSIONS")
        self.add_menu([("Ouvrir le dossier des missions", "folder", lambda: open_path(C.missions_dir())),
                       ("À propos", "about", self._about)])
        self.name: str | None = None
        self.root: Path | None = None
        self.meta: dict = {}

        self.p_overview = self.page("mission", "Mission", "briefcase-symbolic")
        self.p_hosts = self.page("hotes", "Hôtes", "network-server-symbolic")
        self.p_evidence = self.page("preuves", "Preuves", "camera-photo-symbolic")
        self.p_creds = self.page("identifiants", "Identifiants", "dialog-password-symbolic")
        self.p_check = self.page("checklists", "Checklists", "object-select-symbolic")
        self.p_ops = self.page("operations", "Opérations", "system-run-symbolic")
        self.refresh()

    # ------------------------------------------------------------------ état
    def refresh(self) -> None:
        self.name = M.active_name()
        self.root = None
        self.meta = {}
        if self.name and S.vault_is_open(self.name):
            try:
                self.root = M.mission_dir(self.name)
                self.meta = M.load_meta(self.name)
            except C.HoposError:
                self.root = None
        for build in (self._overview, self._hosts, self._evidence, self._creds, self._checklists, self._ops):
            build()

    def _no_mission(self, box: Gtk.Box, what: str) -> bool:
        if self.root:
            return False
        sp = Adw.StatusPage(icon_name="briefcase-symbolic", title="Aucune mission ouverte",
                            description=f"Ouvrez ou créez une mission dans l'onglet « Mission » pour {what}.")
        box.append(sp)
        return True

    # ------------------------------------------------------------------ Mission
    def _overview(self) -> None:
        box = self.p_overview
        clear(box)
        h, _img, title, sub = hero("briefcase-symbolic")
        box.append(h)
        bar = Gtk.Box(spacing=8)
        bar.add_css_class("action-bar")
        if self.root:
            inside, window = M.window_state(self.meta)
            set_hero_state(h, "ok" if inside else "alert")
            title.set_text(f"Mission {self.name}")
            sub.set_text(shown(f"{self.meta.get('client') or 'Client non renseigné'} · "
                               f"{'dans la fenêtre autorisée' if inside else 'HORS FENÊTRE AUTORISÉE'} ({window})"))
            bar.append(button("Ouvrir le dossier", lambda: open_path(self.root), icon="folder-open-symbolic"))
            bar.append(button("Fermer et chiffrer", self._close, icon="changes-prevent-symbolic"))
        elif self.name:
            set_hero_state(h, "learning")
            title.set_text(f"Mission {self.name} : coffre fermé")
            sub.set_text("Le dossier de la mission est chiffré. Ouvrez-le pour travailler.")
            bar.append(button("Ouvrir le coffre", lambda: self._open(self.name), "suggested-action",
                              "changes-allow-symbolic"))
        else:
            set_hero_state(h, "off")
            title.set_text("Aucune mission active")
            sub.set_text("Chaque mission vit dans un coffre chiffré, avec un périmètre et une fenêtre "
                         "horaire : Arsenal, Radar et les scans planifiés refusent tout ce qui en sort.")
        bar.append(button("Nouvelle mission", self._new_dialog, "suggested-action" if not self.name else None,
                          "list-add-symbolic"))
        box.append(bar)

        if self.root:
            grid = Gtk.Box(spacing=12, homogeneous=True)
            counts = (
                (len(list((self.root / "hotes").glob("*.md"))), "HÔTES NOTÉS"),
                (len(list((self.root / "preuves").glob("*.png"))), "PREUVES"),
                (len(list((self.root / "scans").iterdir())) if (self.root / "scans").is_dir() else 0, "SCANS"),
                (len(M._creds()), "IDENTIFIANTS"),
            )
            for n, cap in counts:
                grid.append(kpi(str(n), cap)[0])
            box.append(grid)
            box.append(section("Fiche de mission"))
            lst = boxed_list()
            lst.append(row("Client", self.meta.get("client") or "—", "avatar-default-symbolic"))
            lst.append(row("Périmètre autorisé", ", ".join(self.meta.get("perimetre", [])), "network-workgroup-symbolic",
                           mono=True))
            lst.append(row("Fenêtre", f"{self.meta.get('debut', '?')} → {self.meta.get('fin', '?')}",
                           "x-office-calendar-symbolic", mono=True))
            lst.append(row("Dossier", str(self.root), "folder-symbolic", mono=True))
            box.append(lst)

        box.append(section("Toutes les missions et coffres"))
        lst = boxed_list()
        vaults = S.vault_list()
        if not vaults:
            lst.append(row("Aucune mission pour l'instant", "Créez-en une avec « Nouvelle mission ».",
                           "dialog-information-symbolic"))
        for v in vaults:
            r = row(v["nom"], "ouvert" if v["ouvert"] else "chiffré",
                    "changes-allow-symbolic" if v["ouvert"] else "changes-prevent-symbolic")
            if v["nom"] == self.name:
                r.add_suffix(tag("ACTIVE", "ok"))
            else:
                r.add_suffix(button("Activer", lambda n=v["nom"]: self._open(n)))
            lst.append(r)
        box.append(lst)

    def _open(self, name: str) -> None:
        self.toast("Saisissez le mot de passe du coffre dans la fenêtre qui s'ouvre…")
        quick(self, hopos("mission", "open", name), f"Mission {name} ouverte.", self.refresh)

    def _close(self) -> None:
        self.confirm("Fermer la mission ?", "Le coffre sera démonté et chiffré. Fermez d'abord les "
                     "fichiers ouverts depuis le dossier de mission.", "Fermer et chiffrer",
                     lambda: quick(self, hopos("mission", "close"), then=self.refresh))

    def _new_dialog(self) -> None:
        dlg = Adw.Dialog(title="Nouvelle mission", content_width=560)
        tv = Adw.ToolbarView()
        tv.add_top_bar(Adw.HeaderBar())
        page = Adw.PreferencesPage()
        grp = Adw.PreferencesGroup(description="Le dossier de mission est créé dans un coffre chiffré "
                                               "(AES-256-GCM) : vous choisirez son mot de passe juste après.")
        name = entry_row("Nom (lettres, chiffres, - et _)")
        client = entry_row("Client")
        scope = entry_row("Périmètre : CIDR et domaines séparés par des virgules")
        now = datetime.now().replace(second=0, microsecond=0)
        start = entry_row("Début (AAAA-MM-JJ HH:MM)")
        start.set_text(f"{now:%Y-%m-%d %H:%M}")
        end = entry_row("Fin (AAAA-MM-JJ HH:MM)")
        end.set_text(f"{now + timedelta(days=5):%Y-%m-%d} 18:00")
        for w in (name, client, scope, start, end):
            grp.add(w)
        page.add(grp)
        err = label("", ("output-status", "bad"), wrap=True, mask=False)
        go = button("Créer la mission", lambda: submit(), "suggested-action")
        go.set_halign(Gtk.Align.END)
        foot = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_start=24, margin_end=24,
                       margin_bottom=24)
        foot.append(err)
        foot.append(go)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        body.append(page)
        body.append(foot)
        tv.set_content(body)
        dlg.set_child(tv)

        def submit():
            n = name.get_text().strip()
            # Validation côté interface (la console revalide tout)
            if not C.NAME_RE.fullmatch(n):
                err.set_text("Nom invalide : lettres, chiffres, « - » et « _ » uniquement (48 max).")
                return
            try:
                M._parse_scope(scope.get_text())
                d1, d2 = M._parse_dt(start.get_text()), M._parse_dt(end.get_text())
            except C.HoposError as exc:
                err.set_text(str(exc))
                return
            if d2 <= d1:
                err.set_text("La fin de la fenêtre doit suivre le début.")
                return
            dlg.close()
            self.run_output("Création de la mission", hopos(
                "mission", "new", n, "--client", client.get_text().strip(), "--scope", scope.get_text().strip(),
                "--start", start.get_text().strip(), "--end", end.get_text().strip()), then=self.refresh,
                note="Une fenêtre va vous demander le mot de passe du coffre (deux fois).")
        dlg.present(self)

    # ------------------------------------------------------------------ Hôtes
    def _hosts(self) -> None:
        box = self.p_hosts
        clear(box)
        if self._no_mission(box, "prendre des notes par hôte"):
            return
        box.append(section("Ajouter une note"))
        lst = boxed_list()
        host = entry_row("Hôte (IP ou nom)")
        text = entry_row("Note")
        lst.append(host)
        lst.append(text)
        box.append(lst)

        def add():
            h, t = host.get_text().strip(), text.get_text().strip()
            try:
                C.valid_host(h)
            except C.HoposError as exc:
                self.toast(str(exc))
                return
            if not t:
                self.toast("Note vide.")
                return
            quick(self, hopos("note", h, t), "Note ajoutée.", self._hosts)

        b = button("Ajouter", add, "suggested-action", "list-add-symbolic")
        b.set_halign(Gtk.Align.END)
        box.append(b)
        text.connect("entry-activated", lambda *_: add())

        box.append(section("Hôtes notés"))
        notes = sorted((self.root / "hotes").glob("*.md"))
        if not notes:
            box.append(label("Aucun hôte noté pour l'instant.", ("muted",), mask=False))
        lst = boxed_list()
        for p in notes:
            exp = Adw.ExpanderRow(title=shown(p.stem))
            exp.set_use_markup(False)
            exp.add_prefix(Gtk.Image(icon_name="computer-symbolic"))
            try:
                content = p.read_text(encoding="utf-8")
            except OSError:
                content = ""
            n = sum(1 for l in content.splitlines() if l.startswith("- "))
            exp.set_subtitle(f"{n} note(s)")
            tv = Gtk.TextView(editable=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
            tv.add_css_class("note-view")
            tv.get_buffer().set_text(shown(content))
            exp.add_row(tv)
            lst.append(exp)
        box.append(lst)

    # ------------------------------------------------------------------ Preuves
    def _evidence(self) -> None:
        box = self.p_evidence
        clear(box)
        if self._no_mission(box, "capturer des preuves"):
            return
        box.append(section("Nouvelle preuve"))
        lst = boxed_list()
        caption = entry_row("Légende (ex. : injection SQL sur /login)")
        full = Adw.SwitchRow(title="Écran entier", subtitle="Sinon, sélectionnez une zone à la souris")
        lst.append(caption)
        lst.append(full)
        box.append(lst)

        def shoot():
            args = ["evidence", caption.get_text().strip()[:160]]
            if full.get_active():
                args.append("--full")
            self.minimize()
            quick(self, hopos(*args), "Preuve enregistrée et consignée (SHA-256) dans le journal scellé.",
                  lambda: (self.present(), self._evidence()))

        b = button("Capturer", shoot, "suggested-action", "camera-photo-symbolic",
                   tooltip="Raccourci global : Super+Impr")
        b.set_halign(Gtk.Align.END)
        box.append(b)

        shots = sorted((self.root / "preuves").glob("preuve-*.png"), reverse=True)[:60]
        box.append(section(f"PREUVES ({len(shots)})"))
        if not shots:
            box.append(label("Aucune preuve capturée.", ("muted",), mask=False))
            return
        flow = Gtk.FlowBox(selection_mode=Gtk.SelectionMode.NONE, max_children_per_line=4,
                           column_spacing=12, row_spacing=12, homogeneous=True)
        flow.add_css_class("evidence-grid")
        for p in shots:
            card = Gtk.Button(tooltip_text=f"Ouvrir {p.name}")
            card.add_css_class("flat")
            inner = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            inner.add_css_class("evidence-card")
            pic = Gtk.Picture.new_for_filename(str(p))
            pic.set_content_fit(Gtk.ContentFit.COVER)
            pic.set_size_request(220, 130)
            pic.set_alternative_text(p.name)
            inner.append(pic)
            inner.append(label(p.stem.replace("preuve-", ""), ("evidence-caption",), mask=False))
            card.set_child(inner)
            card.connect("clicked", lambda _b, f=p: open_path(f))
            flow.append(card)
        box.append(flow)

    # ------------------------------------------------------------------ Identifiants
    def _creds(self) -> None:
        box = self.p_creds
        clear(box)
        if self._no_mission(box, "conserver des identifiants"):
            return
        box.append(label("Les secrets restent dans le coffre chiffré de la mission. Ils ne sont jamais "
                         "affichés : « Copier » les place 30 secondes dans le presse-papiers.",
                         ("muted",), wrap=True, mask=False))
        box.append(section("Ajouter"))
        lst = boxed_list()
        host = entry_row("Hôte")
        service = entry_row("Service (ssh, smb, web…)")
        user = entry_row("Utilisateur")
        secret = entry_row("Secret", password=True)
        for w in (host, service, user, secret):
            lst.append(w)
        box.append(lst)

        def add():
            h, u, s = host.get_text().strip(), user.get_text().strip(), secret.get_text()
            try:
                C.valid_host(h)
            except C.HoposError as exc:
                self.toast(str(exc))
                return
            if not u or not s or "\n" in s:
                self.toast("Utilisateur et secret (sur une ligne) requis.")
                return
            secret.set_text("")
            quick(self, hopos("creds", "add", "--host", h, "--user", u, "--service", service.get_text().strip()),
                  "Identifiant enregistré.", self._creds, stdin_text=s + "\n")

        b = button("Enregistrer", add, "suggested-action", "list-add-symbolic")
        b.set_halign(Gtk.Align.END)
        box.append(b)

        box.append(section("Identifiants de la mission"))
        items = M._creds()
        lst = boxed_list()
        if not items:
            lst.append(row("Aucun identifiant enregistré", icon="dialog-information-symbolic"))
        for c in items:
            r = row(f"{c.get('utilisateur', '')} @ {c.get('hote', '')}",
                    f"{c.get('service') or 'service ?'} · ajouté {str(c.get('ajoute', ''))[:16]}",
                    "dialog-password-symbolic")
            r.add_suffix(button("Copier", lambda i=c["id"]: quick(
                self, hopos("creds", "copy", str(i)), "Secret copié (effacé dans 30 s)."), icon="edit-copy-symbolic"))
            lst.append(r)
        box.append(lst)

    # ------------------------------------------------------------------ Checklists
    def _checklists(self) -> None:
        box = self.p_check
        clear(box)
        kinds = list(M.CHECKLISTS)
        labels = {"web": "Application web", "ad": "Active Directory", "wifi": "Wi-Fi",
                  "mobile": "Mobile", "osint": "OSINT"}
        pick = combo_row("Méthodologie", [labels[k] for k in kinds],
                         "Cochée dans le coffre de la mission" if self.root else
                         "Lecture seule : ouvrez une mission pour cocher")
        top = boxed_list()
        top.append(pick)
        box.append(top)
        holder = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.append(holder)
        pick.connect("notify::selected", lambda *_: self._fill_checklist(holder, kinds[pick.get_selected()]))
        self._fill_checklist(holder, kinds[0])

    def _fill_checklist(self, holder: Gtk.Box, kind: str) -> None:
        clear(holder)
        src = C.SHARE / "checklists" / f"{kind}.md"
        path = self.root / "checklists" / f"{kind}.md" if self.root else None
        if path and not path.exists() and src.exists():
            C.write_private(path, src.read_text(encoding="utf-8"))
        target = path or src
        try:
            lines = target.read_text(encoding="utf-8").splitlines()
        except OSError:
            holder.append(label("Checklist introuvable.", ("muted",), mask=False))
            return
        total = sum(1 for l in lines if CHECK_RE.match(l))
        done = sum(1 for l in lines if l.startswith("- [x]"))
        bar = Gtk.ProgressBar(fraction=(done / total) if total else 0)
        bar.add_css_class("checklist")
        status = label(f"{done}/{total} contrôles faits", ("muted",), mask=False)
        holder.append(status)
        holder.append(bar)
        lst = None
        state = {"done": done}
        for i, line in enumerate(lines):
            if line.startswith("## "):
                holder.append(section(line[3:]))
                lst = boxed_list()
                holder.append(lst)
                continue
            m = CHECK_RE.match(line)
            if not m:
                continue
            if lst is None:
                lst = boxed_list()
                holder.append(lst)
            r = Adw.ActionRow(title=m.group(2))
            r.set_use_markup(False)
            chk = Gtk.CheckButton(active=m.group(1) == "x", sensitive=path is not None, valign=Gtk.Align.CENTER)
            chk.update_property([Gtk.AccessibleProperty.LABEL], [m.group(2)])
            r.add_prefix(chk)
            r.set_activatable_widget(chk)

            def toggled(c, idx=i, text=m.group(2)):
                lines[idx] = f"- [{'x' if c.get_active() else ' '}] {text}"
                C.write_private(path, "\n".join(lines) + "\n")
                state["done"] += 1 if c.get_active() else -1
                bar.set_fraction(state["done"] / total if total else 0)
                status.set_text(f"{state['done']}/{total} contrôles faits")
            if path:
                chk.connect("toggled", toggled)
            lst.append(r)

    # ------------------------------------------------------------------ Opérations
    def _ops(self) -> None:
        box = self.p_ops
        clear(box)
        box.append(section("Contrôle de périmètre"))
        box.append(label("Collez une commande : hopOS vérifie que toutes ses cibles sont dans le périmètre "
                         "et la fenêtre de la mission active.", ("muted",), wrap=True, mask=False))
        lst = boxed_list()
        cmd = entry_row("Commande (ex. : nmap -sV 10.0.0.5)")
        lst.append(cmd)
        box.append(lst)
        result = label("", ("output-status",), wrap=True)
        box.append(result)

        def check():
            try:
                argv = shlex.split(cmd.get_text())
            except ValueError:
                result.set_text("Commande mal formée (guillemets ?).")
                return
            if not argv:
                return

            def ok(d):
                for c in ("ok", "bad"):
                    result.remove_css_class(c)
                d = d or {}
                result.add_css_class("ok" if d.get("ok") else "bad")
                cibles = ", ".join(d.get("cibles", [])) or "aucune cible détectée"
                result.set_text(shown(("✔ Autorisé" if d.get("ok") else "✘ Refusé") +
                                      f" — {d.get('raison', '')} · cibles : {cibles}"))
            hopos_json(["scope", "--", *argv], ok, lambda e: result.set_text(e))
        cmd.connect("entry-activated", lambda *_: check())
        b = button("Vérifier", check, icon="emblem-ok-symbolic")
        b.set_halign(Gtk.Align.END)
        box.append(b)

        if self.root:
            box.append(section("Planifier un scan dans la fenêtre"))
            lst = boxed_list()
            at = entry_row("Quand (AAAA-MM-JJ HH:MM)")
            at.set_text(f"{datetime.now() + timedelta(hours=1):%Y-%m-%d %H:00}")
            scmd = entry_row("Commande (ex. : nmap -oX scan.xml 10.0.0.0/24)")
            lst.append(at)
            lst.append(scmd)
            box.append(lst)

            def plan():
                try:
                    argv = shlex.split(scmd.get_text())
                    M._parse_dt(at.get_text())
                except (ValueError, C.HoposError) as exc:
                    self.toast(str(exc) or "Commande mal formée.")
                    return
                if argv:
                    quick(self, hopos("schedule", "--at", at.get_text().strip(), "--", *argv))
            b = button("Planifier", plan, icon="alarm-symbolic")
            b.set_halign(Gtk.Align.END)
            box.append(b)

            box.append(section("Scans et cartographie"))
            lst = boxed_list()
            scans = sorted((self.root / "scans").iterdir(), reverse=True)[:30] if (self.root / "scans").is_dir() else []
            r = row("Carte du réseau", "Générée depuis les résultats nmap XML du dossier scans",
                    "network-workgroup-symbolic")
            r.add_suffix(button("Générer", lambda: quick(self, hopos("map"), then=None), icon="view-grid-symbolic"))
            lst.append(r)
            for p in scans:
                r = row(p.name, f"{p.stat().st_size // 1024} Ko", "text-x-generic-symbolic", mono=True)
                r.add_suffix(button("Ouvrir", lambda f=p: open_path(f)))
                lst.append(r)
            box.append(lst)

        box.append(section("Labos d'entraînement (locaux, 127.0.0.1)"))
        box.append(label("Applications volontairement vulnérables, isolées dans Docker et jamais exposées au "
                         "réseau. Démarrer demande votre mot de passe.", ("muted",), wrap=True, mask=False))
        lst = boxed_list()
        for name, (image, port, _inner, creds) in M.LABS.items():
            r = row(name, f"http://127.0.0.1:{port} · {creds}", "applications-science-symbolic")
            r.add_suffix(button("Démarrer", lambda n=name: self.run_output(
                f"Labo {n}", admin("hopos", "lab", "start", n)), icon="media-playback-start-symbolic"))
            r.add_suffix(button("Ouvrir", lambda p=port: Gtk.UriLauncher.new(f"http://127.0.0.1:{p}").launch(
                self, None, None, None)))
            r.add_suffix(button("Arrêter", lambda n=name: quick(self, admin("hopos", "lab", "stop", n)),
                                icon="media-playback-stop-symbolic"))
            lst.append(r)
        box.append(lst)

    def _about(self) -> None:
        Adw.AboutDialog(application_name="hopOS Missions", application_icon=APP_ID, developer_name="hopOS",
                        comments="Missions de pentest : périmètre, notes, preuves, identifiants, "
                                 "checklists et planification, dans des coffres chiffrés.").present(self)


def main() -> int:
    return run_app(APP_ID, MissionsWindow)

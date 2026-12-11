"""hopOS Arsenal : console graphique d'attaque pour pentest autorisé.

Chaque action est bornée au périmètre de la mission active (ou exige une attestation).
L'interface n'implémente aucune attaque : elle pilote les outils de Kali via radar.arsenal.
"""

from __future__ import annotations

import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk, Pango  # noqa: E402

from .. import arsenal  # noqa: E402
from .common import clear, label, shown  # noqa: E402
from .shell import ToolWindow, boxed_list, run, scrolled, section  # noqa: E402

APP_ID = "org.hopos.Arsenal"
DANGER = {"faible": ("ok", "faible"), "moyen": ("warn", "moyen"), "eleve": ("bad", "élevé")}
CAT_ICON = {"Énumération": "system-search-symbolic", "Force brute": "dialog-password-symbolic",
            "Web": "web-browser-symbolic", "Mots de passe": "channel-secure-symbolic"}


class ArsenalWindow(ToolWindow):
    def __init__(self, app):
        super().__init__(app, "hopOS Arsenal", "Arsenal", (1320, 860))
        self.tool: arsenal.Tool | None = None
        self.attack: arsenal.Attack | None = None
        self.fields: dict = {}
        self.attested: set = set()

        self.add_menu([("Journal des commandes", "logs", self._show_logs),
                       ("À propos de l'Arsenal", "about", self._about)])

        # Bandeau mission / périmètre
        self.banner = Adw.Banner(revealed=False)
        self.view.add_top_bar(self.banner)

        # Colonne gauche : catégories et outils
        nav = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        nav.add_css_class("side")
        nav.set_size_request(290, -1)
        self.tool_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.tool_list.add_css_class("navigation-sidebar")
        self.tool_list.connect("row-selected", self._select_tool)
        for cat in arsenal.CATEGORIES:
            h = label(cat, ("tool-section",), mask=False)
            row = Gtk.ListBoxRow(activatable=False, selectable=False)
            row.set_child(h)
            self.tool_list.append(row)
            for t in [t for t in arsenal.TOOLS if t.category == cat]:
                self.tool_list.append(self._tool_row(t))
        nav.append(scrolled(self.tool_list))

        # Colonne droite : formulaire + sortie
        self.right = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        welcome = Adw.StatusPage(icon_name="security-medium-symbolic", title="hopOS Arsenal",
                                 description="Sélectionnez un outil à gauche. Chaque action reste bornée au "
                                             "périmètre de la mission active : testez pour corriger avant un attaquant.")
        self.right.add_named(welcome, "welcome")
        self.right.add_named(self._build_panel(), "panel")

        split = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        split.append(nav)
        sep = Gtk.Separator(orientation=Gtk.Orientation.VERTICAL)
        split.append(sep)
        self.right.set_hexpand(True)
        split.append(self.right)
        self.view.set_content(split)

        self._refresh_mission()
        GLib.timeout_add_seconds(15, lambda: (self._refresh_mission(), True)[1])

    # ------------------------------------------------------------------ navigation
    def _tool_row(self, t: arsenal.Tool) -> Gtk.ListBoxRow:
        row = Gtk.ListBoxRow()
        row._tool = t  # type: ignore[attr-defined]
        box = Gtk.Box(spacing=10, margin_top=6, margin_bottom=6, margin_start=10, margin_end=10)
        box.append(Gtk.Image(icon_name=CAT_ICON.get(t.category, "application-x-executable-symbolic")))
        txt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, hexpand=True)
        txt.append(label(t.label, mask=False))
        txt.append(label(t.binary, ("time",), mask=False))
        box.append(txt)
        cls, lbl = DANGER[t.danger]
        if not t.installed:
            box.append(_tag("absent", "bad"))
        else:
            box.append(_tag(lbl, cls))
        row.set_child(box)
        row.set_sensitive(t.installed)
        return row

    def _select_tool(self, _lb, row):
        if row is None or not hasattr(row, "_tool"):
            return
        self.tool = row._tool
        self._build_form()
        self.right.set_visible_child_name("panel")

    # ------------------------------------------------------------------ panneau
    def _build_panel(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        head = Gtk.Box(spacing=12, margin_top=16, margin_start=16, margin_end=16, margin_bottom=8)
        self.p_title = label("", ("big-title",), mask=False)
        head.append(self.p_title)
        self.p_danger = _tag("", "warn")
        self.p_danger.set_valign(Gtk.Align.CENTER)
        head.append(self.p_danger)
        self.run_btn = Gtk.Button(label="Lancer", halign=Gtk.Align.END, hexpand=True)
        self.run_btn.add_css_class("suggested-action")
        self.run_btn.connect("clicked", lambda *_: self._launch())
        head.append(self.run_btn)
        box.append(head)
        self.p_summary = label("", ("muted",), wrap=True)
        self.p_summary.set_margin_start(16)
        self.p_summary.set_margin_end(16)
        box.append(self.p_summary)

        self.form = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin_top=12,
                            margin_start=16, margin_end=16, margin_bottom=8)
        box.append(self.form)

        # Sortie en direct + résultats
        self.output = Gtk.TextView(editable=False, monospace=True, cursor_visible=False,
                                   wrap_mode=Gtk.WrapMode.WORD_CHAR, top_margin=8, left_margin=10)
        self.output.add_css_class("detail-text")
        osw = scrolled(self.output)
        self.findings_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_start=16,
                                    margin_end=16, margin_top=4, margin_bottom=8)
        fsec = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        fsec.append(section("Résultats notables"))
        self.findings_list = boxed_list()
        fsec.append(self.findings_list)
        self.findings_box.append(fsec)
        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, wide_handle=True, vexpand=True)
        paned.set_start_child(osw)
        paned.set_end_child(scrolled(self.findings_box, vexpand=False))
        paned.set_position(440)
        box.append(paned)
        return box

    def _build_form(self):
        t = self.tool
        self.p_title.set_label(t.label)
        self.p_summary.set_label(t.summary)
        cls, lbl = DANGER[t.danger]
        self.p_danger.set_label("risque " + lbl)
        self.p_danger.set_css_classes(["tag", cls])
        clear(self.form)
        self.fields = {}
        for f in t.fields:
            row = Gtk.Box(spacing=10)
            lab = label(f["label"], ("muted",), mask=False)
            lab.set_size_request(230, -1)
            lab.set_xalign(0)
            row.append(lab)
            if f["kind"] == "wordlist":
                dd, paths = self._wordlist_widget(f.get("wl", "passwords"))
                widget = dd
                widget._paths = paths  # type: ignore[attr-defined]
            elif f["kind"] == "file":
                widget = self._file_widget()
            else:
                widget = Gtk.Entry(hexpand=True, text=f.get("default", ""))
                if f["kind"] == "password":
                    widget.set_visibility(False)
                widget.set_input_purpose(Gtk.InputPurpose.URL if "url" in f["name"] else Gtk.InputPurpose.FREE_FORM)
            self.fields[f["name"]] = (f, widget)
            row.append(widget)
            self.form.append(row)
        self.output.get_buffer().set_text("")
        clear(self.findings_list)
        self._refresh_mission()

    def _wordlist_widget(self, kind):
        items = arsenal.available_wordlists(kind)
        strings = [lbl for lbl, _ in items] or ["(aucun dictionnaire installé)"]
        dd = Gtk.DropDown.new_from_strings(strings)
        dd.set_hexpand(True)
        return dd, [p for _, p in items]

    def _file_widget(self):
        box = Gtk.Box(spacing=6, hexpand=True)
        entry = Gtk.Entry(hexpand=True, placeholder_text="Fichier de hachés…")
        btn = Gtk.Button(icon_name="document-open-symbolic")
        def pick(*_):
            dlg = Gtk.FileDialog(title="Choisir le fichier de hachés")
            dlg.open(self, None, lambda d, r: self._set_path(entry, d, r))
        btn.connect("clicked", pick)
        box.append(entry)
        box.append(btn)
        box._entry = entry  # type: ignore[attr-defined]
        return box

    def _set_path(self, entry, dlg, res):
        try:
            entry.set_text(dlg.open_finish(res).get_path())
        except GLib.Error:
            pass

    def _ctx(self) -> dict:
        ctx = {}
        for name, (f, w) in self.fields.items():
            if f["kind"] == "wordlist":
                paths = getattr(w, "_paths", [])
                i = w.get_selected()
                ctx[name] = paths[i] if 0 <= i < len(paths) else ""
            elif f["kind"] == "file":
                ctx[name] = w._entry.get_text().strip()
            else:
                ctx[name] = w.get_text().strip()
        return ctx

    # ------------------------------------------------------------------ mission
    def _refresh_mission(self):
        st = arsenal.mission_state()
        if st.get("active"):
            self.banner.set_title(shown(f"Mission active : {st.get('mission', '')} — "
                                        f"périmètre {st.get('périmètre', st.get('perimetre', '?'))}. "
                                        "Les cibles hors périmètre sont refusées."))
            self.banner.remove_css_class("error")
            self.banner.set_revealed(True)
        else:
            self.banner.set_title("Aucune mission active : une attestation d'autorisation sera demandée pour "
                                  "chaque cible. Créez une mission avec « hopos mission new ».")
            self.banner.set_revealed(True)

    # ------------------------------------------------------------------ exécution
    def _launch(self):
        t = self.tool
        if self.attack and self.attack.running:
            self.attack.stop()
            return
        ctx = self._ctx()
        err = arsenal.validate(t, ctx)
        if err:
            self.toast(err)
            return
        if t.net:
            target = t.target(ctx)
            ok, reason = arsenal.scope_check(target)
            if not ok:
                self.toast(f"⛔ {reason}", 6)
                return
            if not arsenal.mission_state().get("active") and target not in self.attested:
                self._ask_attestation(target, lambda: self._run(ctx))
                return
        self._run(ctx)

    def _ask_attestation(self, target, proceed):
        dlg = Adw.AlertDialog(
            heading="Autorisation requise",
            body=f"Vous allez lancer une action offensive contre « {target} ».\n\n"
                 "Confirmez que ce système vous appartient ou que vous disposez d'une autorisation ÉCRITE "
                 "de son propriétaire. Toute action non autorisée est illégale (au Bénin : Code du numérique, "
                 "loi 2017-20).")
        dlg.add_response("cancel", "Annuler")
        dlg.add_response("ok", "J'ai l'autorisation — continuer")
        dlg.set_response_appearance("ok", Adw.ResponseAppearance.DESTRUCTIVE)

        def done(_d, resp):
            if resp == "ok":
                self.attested.add(target)
                proceed()
        dlg.connect("response", done)
        dlg.present(self)

    def _run(self, ctx):
        buf = self.output.get_buffer()
        buf.set_text("")
        clear(self.findings_list)
        self.run_btn.set_label("Arrêter")
        self.run_btn.remove_css_class("suggested-action")
        self.run_btn.add_css_class("destructive-action")
        self.attack = arsenal.Attack(self.tool, ctx,
                                     on_line=lambda s: GLib.idle_add(self._append, s),
                                     on_end=lambda a: GLib.idle_add(self._finished, a))
        try:
            self.attack.start()
        except Exception as exc:  # noqa: BLE001
            self.toast(f"Échec du lancement : {exc}")
            self._reset_button()

    def _append(self, text):
        buf = self.output.get_buffer()
        buf.insert(buf.get_end_iter(), text)
        if buf.get_line_count() > 5000:  # borne mémoire
            start = buf.get_start_iter()
            stop = buf.get_iter_at_line(1000)[1]
            buf.delete(start, stop)
        mark = buf.create_mark(None, buf.get_end_iter(), False)
        self.output.scroll_to_mark(mark, 0, False, 0, 0)
        return False

    def _finished(self, atk):
        self._reset_button()
        clear(self.findings_list)
        if atk.findings:
            for line in atk.findings:
                r = Adw.ActionRow(title=shown(line))
                r.set_use_markup(False)
                r.add_prefix(Gtk.Image(icon_name="emblem-important-symbolic"))
                self.findings_list.append(r)
        else:
            self.findings_list.append(Adw.ActionRow(title="Aucun résultat notable détecté automatiquement — "
                                                          "lisez la sortie complète ci-dessus."))
        code = atk.returncode
        dur = int(time.time() - atk.started)
        self.toast(f"Terminé en {dur}s (code {code}) · {len(atk.findings)} résultat(s)")
        self._append(f"\n— Fin (code {code}, {dur}s). Journal : {atk.log_path}\n")
        return False

    def _reset_button(self):
        self.run_btn.set_label("Lancer")
        self.run_btn.remove_css_class("destructive-action")
        self.run_btn.add_css_class("suggested-action")

    def _show_logs(self):
        import subprocess
        arsenal.LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        subprocess.Popen(["xdg-open", str(arsenal.LOG_DIR)], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

    def _about(self):
        Adw.AboutDialog(
            application_name="hopOS Arsenal", application_icon=APP_ID, version="1.0",
            developer_name="hopOS", license_type=Gtk.License.GPL_3_0,
            comments="Console d'attaque pour pentest autorisé : énumération, force brute, audit web, "
                     "cassage de mots de passe hors ligne. Toute action est bornée au périmètre de la "
                     "mission. Usage réservé aux systèmes autorisés.").present(self)


def _tag(text, cls):
    t = label(text, ("tag", cls), mask=False)
    t.set_valign(Gtk.Align.CENTER)
    return t


def main(argv=None) -> int:
    return run(APP_ID, ArsenalWindow)

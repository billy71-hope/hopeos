"""hopOS Radar Web : audit de sécurité non destructif d'un site web autorisé."""

from __future__ import annotations

import getpass
import json
import os
import threading
from datetime import datetime
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

from .. import web  # noqa: E402
from ..report import render_generic  # noqa: E402
from .common import clear, finding_row, human_date, label, safe_filename, write_private  # noqa: E402
from .mapview import ScoreRing  # noqa: E402
from .shell import ToolWindow, boxed_list, clamp, kpi, run, scrolled, section  # noqa: E402

APP_ID = "org.hopos.RadarWeb"
DATA = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "hopos" / "web"


def _journal(text: str) -> None:
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(DATA / "journal.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} {text}\n")


class WebWindow(ToolWindow):
    def __init__(self, app):
        super().__init__(app, "hopOS Radar Web", "Web")
        self.result: dict | None = None
        self.cancel = threading.Event()
        self.add_menu([("Exporter le rapport…", "export", self.export),
                       ("Nouvel audit", "new", self.new_audit)])
        self.stack = Adw.ViewStack()
        self.header.set_title_widget(Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE))
        self.progress = Gtk.ProgressBar()
        self.progress.add_css_class("scan")
        self.progress.set_visible(False)
        self.view.add_top_bar(self.progress)

        # ---- Audit
        self.audit_stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE, transition_duration=200)
        start = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16, valign=Gtk.Align.CENTER)
        start.add_css_class("tool-page")
        start.append(Gtk.Image(icon_name="web-browser-symbolic", pixel_size=72))
        start.append(label("Auditer un site web", ("big-title",), xalign=0.5, mask=False))
        start.append(label("Chiffrement, en-têtes de sécurité, cookies, fichiers sensibles exposés, technologies "
                           "vulnérables… Tests non destructifs : aucune attaque, environ 40 requêtes.",
                           ("muted",), xalign=0.5, wrap=True, mask=False))
        self.url = Gtk.Entry(placeholder_text="https://exemple.bj", input_purpose=Gtk.InputPurpose.URL)
        self.url.add_css_class("hero-entry")
        self.url.connect("activate", lambda *_: self.start())
        start.append(self.url)
        self.attest = Gtk.CheckButton(label="Ce site m'appartient, ou je dispose d'une autorisation écrite de son "
                                            "propriétaire pour le tester.")
        start.append(self.attest)
        self.go = Gtk.Button(label="Lancer l'audit", halign=Gtk.Align.CENTER)
        self.go.add_css_class("suggested-action")
        self.go.add_css_class("pill")
        self.go.connect("clicked", lambda *_: self.start())
        start.append(self.go)
        self.step = label("", ("muted",), xalign=0.5, mask=False)
        start.append(self.step)
        self.cancel_btn = Gtk.Button(label="Annuler", halign=Gtk.Align.CENTER, visible=False)
        self.cancel_btn.connect("clicked", lambda *_: self.cancel.set())
        start.append(self.cancel_btn)
        self.audit_stack.add_named(clamp(start, 640), "start")

        res = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        res.add_css_class("tool-page")
        top = Gtk.Box(spacing=16)
        self.ring = ScoreRing()
        self.ring.set_size_request(120, 120)
        top.append(self.ring)
        head = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4, valign=Gtk.Align.CENTER, hexpand=True)
        self.r_title = label("", ("big-title",), mask=False)
        self.r_sub = label("", ("muted",), wrap=True)
        head.append(self.r_title)
        head.append(self.r_sub)
        top.append(head)
        res.append(top)
        kp = Gtk.Box(spacing=12, homogeneous=True)
        self.kpis = {}
        for sev, cap in (("critique", "CRITIQUES"), ("haute", "HAUTES"), ("moyenne", "MOYENNES"), ("faible", "FAIBLES")):
            b, v = kpi("0", cap)
            self.kpis[sev] = v
            kp.append(b)
        res.append(kp)
        res.append(section("Constats"))
        self.find_list = boxed_list()
        res.append(self.find_list)
        res.append(section("Chiffrement TLS"))
        self.tls_list = boxed_list()
        res.append(self.tls_list)
        res.append(section("Technologies détectées"))
        self.tech_list = boxed_list()
        res.append(self.tech_list)
        res.append(section("En-têtes HTTP de la page d'accueil"))
        self.hdr_list = boxed_list()
        res.append(self.hdr_list)
        self.audit_stack.add_named(scrolled(clamp(res)), "result")
        self.stack.add_titled_with_icon(self.audit_stack, "audit", "Audit", "web-browser-symbolic")

        # ---- Historique
        hpage = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        hpage.add_css_class("tool-page")
        self.hist_list = boxed_list()
        hpage.append(self.hist_list)
        self.stack.add_titled_with_icon(scrolled(clamp(hpage)), "hist", "Historique", "document-open-recent-symbolic")
        self.view.set_content(self.stack)
        self._fill_history()

    # ---------------------------------------------------------------- audit
    def new_audit(self):
        self.audit_stack.set_visible_child_name("start")
        self.stack.set_visible_child_name("audit")

    def start(self):
        if not self.attest.get_active():
            self.toast("Cochez l'attestation d'autorisation avant de lancer l'audit.")
            return
        try:
            url = web.normalize(self.url.get_text())
        except web.AuditError as exc:
            self.toast(str(exc))
            return
        _journal(f"AUDIT-WEB cible={url} par={getpass.getuser()} attestation=oui")
        self.cancel.clear()
        self.go.set_sensitive(False)
        self.cancel_btn.set_visible(True)
        self.progress.set_visible(True)
        self.progress.set_fraction(0)

        def progress(pct, step):
            GLib.idle_add(lambda: (self.progress.set_fraction(pct / 100), self.step.set_label(step), False)[2])

        def work():
            try:
                res, err = web.audit(url, cancel=self.cancel, progress=progress), None
            except web.AuditError as exc:
                res, err = None, str(exc)
            except Exception as exc:  # noqa: BLE001
                res, err = None, f"Erreur inattendue : {exc.__class__.__name__}"
            GLib.idle_add(lambda: (self._done(res, err), False)[1])
        threading.Thread(target=work, daemon=True).start()

    def _done(self, res, err):
        self.go.set_sensitive(True)
        self.cancel_btn.set_visible(False)
        self.progress.set_visible(False)
        self.step.set_label("")
        if err:
            self.toast(err, 6)
            return
        DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
        name = f"{datetime.now().strftime('%Y%m%dT%H%M%S')}-{safe_filename(res['host'])}.json"
        write_private(DATA / name, json.dumps(res, ensure_ascii=False))
        self.show(res)
        self._fill_history()

    def show(self, res: dict):
        self.result = res
        s = res["summary"]
        self.ring.set_score(s["score"], s["grade"])
        self.r_title.set_label(res["host"])
        self.r_sub.set_label(f"{res['url']} · {', '.join(res['addresses'])} · « {res.get('title') or '—'} » · "
                             f"{human_date(res['date'])} · {s.get('requests', 0)} requêtes en {res['duration_s']} s")
        for sev, v in self.kpis.items():
            v.set_label(str(s["counts"].get(sev, 0)))
        clear(self.find_list)
        for f in res["findings"]:
            self.find_list.append(finding_row(f))
        if not res["findings"]:
            self.find_list.append(Adw.ActionRow(title="Aucun problème détecté"))
        clear(self.tls_list)
        t = res["tls"]
        rows = [("HTTPS", "disponible" if t.get("ok") else "indisponible")]
        if t.get("ok"):
            rows += [("Certificat", "valide" if t.get("valid", True) else f"invalide — {t.get('error', '')}"),
                     ("Version / chiffrement", f"{t.get('version', '—')} · {t.get('cipher', '—')}"),
                     ("Titulaire", t.get("subject", "—")), ("Émetteur", t.get("issuer", "—")),
                     ("Expiration", f"{human_date(t.get('expires'))} ({t.get('days_left', '—')} jours)"),
                     ("Anciennes versions acceptées", ", ".join(t.get("legacy", [])) or "aucune")]
        for k, v in rows:
            r = Adw.ActionRow(title=k, subtitle=str(v))
            r.set_use_markup(False)
            self.tls_list.append(r)
        clear(self.tech_list)
        for tname in res["technologies"] or ["Aucune technologie divulguée"]:
            r = Adw.ActionRow(title=tname)
            r.set_use_markup(False)
            self.tech_list.append(r)
        clear(self.hdr_list)
        for k, v in res["headers"]:
            r = Adw.ActionRow(title=k, subtitle=v)
            r.set_use_markup(False)
            r.set_subtitle_selectable(True)
            self.hdr_list.append(r)
        self.audit_stack.set_visible_child_name("result")
        self.stack.set_visible_child_name("audit")

    def _fill_history(self):
        clear(self.hist_list)
        files = sorted(DATA.glob("*.json"), reverse=True)[:100] if DATA.is_dir() else []
        for p in files:
            try:
                res = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            s = res.get("summary", {})
            row = Adw.ActionRow(title=res.get("host", p.stem),
                                subtitle=f"{human_date(res.get('date'))} · score {s.get('score')}/100 · note {s.get('grade')}",
                                activatable=True)
            row.set_use_markup(False)
            row.connect("activated", lambda _r, r=res: self.show(r))
            row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
            self.hist_list.append(row)
        if not files:
            self.hist_list.append(Adw.ActionRow(title="Aucun audit pour l'instant"))

    def export(self):
        if not self.result:
            self.toast("Lancez ou ouvrez d'abord un audit.")
            return
        res = self.result
        dlg = Gtk.FileDialog(title="Exporter le rapport", initial_name=f"audit-web-{safe_filename(res['host'])}.html")

        def done(d, r):
            try:
                f = d.save_finish(r)
            except GLib.Error:
                return
            t = res["tls"]
            html = render_generic(
                f"Audit de sécurité web — {res['host']}", res["url"],
                [("Adresse", res["url"]), ("IP", ", ".join(res["addresses"])), ("Date", human_date(res["date"])),
                 ("TLS", f"{t.get('version', '—')} · expiration {human_date(t.get('expires'))}"),
                 ("Requêtes", str(res["summary"].get("requests", 0)))],
                res["summary"], res["findings"], getpass.getuser(),
                [("Technologies détectées", [(x, "") for x in res["technologies"]])])
            write_private(Path(f.get_path()), html)
            self.toast("Rapport enregistré")
            Gio.AppInfo.launch_default_for_uri(f.get_uri(), None)
        dlg.save(self, None, done)


def main(argv=None) -> int:
    return run(APP_ID, WebWindow)

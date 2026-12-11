"""hopOS Trafic : capture et analyse de paquets en direct (moteur Wireshark), lisible et en français."""

from __future__ import annotations

import getpass
import os
import shutil
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, GObject, Gtk  # noqa: E402

from .. import traffic  # noqa: E402
from .common import clear, label, pill, shown  # noqa: E402
from .shell import BarList, ToolWindow, boxed_list, human_bytes, kpi, run, scrolled, section  # noqa: E402

APP_ID = "org.hopos.Trafic"
MAX_ROWS = 300_000
JOURNAL = traffic.CAPTURE_DIR / "journal.log"


def _journal(text: str) -> None:
    traffic.CAPTURE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(JOURNAL, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} {text}\n")


def proto_class(proto: str, auth: bool) -> str:
    p = proto.upper()
    if auth or p in ("TELNET", "FTP") or p.startswith(("POP", "IMAP")):
        return "proto-clear"
    if p.startswith(("TLS", "SSL", "QUIC", "SSH", "HTTPS")):
        return "proto-tls"
    if p.startswith(("HTTP", "OCSP")):
        return "proto-http"
    if p.startswith(("DNS", "MDNS", "LLMNR", "NBNS")):
        return "proto-dns"
    if p.startswith("ARP"):
        return "proto-arp"
    if p.startswith("ICMP"):
        return "proto-icmp"
    if p == "TCP":
        return "proto-tcp"
    if p in ("UDP", "SSDP", "DHCP", "NTP"):
        return "proto-udp"
    return ""


class Pkt(GObject.Object):
    __gtype_name__ = "hopOSPacket"

    def __init__(self, d: dict):
        super().__init__()
        self.d = d


COLUMNS = [("N°", "n", 70, False), ("Temps", "t", 90, False), ("Source", "src", 190, False),
           ("Destination", "dst", 190, False), ("Protocole", "proto", 110, False),
           ("Long.", "len", 70, False), ("Informations", "info", 400, True)]


class TrafficWindow(ToolWindow):
    def __init__(self, app):
        super().__init__(app, "hopOS Trafic", "Trafic", (1360, 860))
        self.capture: traffic.Capture | None = None
        self.attested = False
        self.matching: set[int] | None = None
        self.started = 0.0

        # ---- en-tête : interface, filtre de capture, bouton
        ifaces = traffic.interfaces()
        self.ifaces = [i for i, _d in ifaces] or ["any"]
        self.iface_dd = Gtk.DropDown.new_from_strings(self.ifaces)
        default = next((i for i, n in enumerate(self.ifaces) if n.startswith(("wl", "en", "eth"))), 0)
        self.iface_dd.set_selected(default)
        self.iface_dd.set_tooltip_text("Interface de capture")
        self.header.pack_start(self.iface_dd)
        self.cap_btn = Gtk.Button(label="Démarrer la capture")
        self.cap_btn.add_css_class("suggested-action")
        self.cap_btn.add_css_class("capture-button")
        self.cap_btn.connect("clicked", lambda *_: self.toggle())
        self.header.pack_end(self.cap_btn)
        self.add_menu([("Ouvrir un fichier de capture…", "open", self.open_file),
                       ("Enregistrer la capture sous…", "save", self.save_file),
                       ("Ouvrir dans Wireshark", "wireshark", self.open_wireshark),
                       ("Aide sur les filtres", "help", self.filter_help)])
        self.toggle_side = Gtk.ToggleButton(icon_name="view-dual-symbolic", active=True,
                                            tooltip_text="Afficher les statistiques")
        self.header.pack_end(self.toggle_side)

        # ---- barre de filtres
        fbar = Gtk.Box(spacing=8)
        fbar.add_css_class("filterbar")
        fbar.append(label("Capture", ("muted",), mask=False))
        self.bpf = Gtk.Entry(placeholder_text="filtre de capture (BPF) : ex. tcp port 80 or udp port 53", width_chars=34)
        fbar.append(self.bpf)
        fbar.append(label("Affichage", ("muted",), mask=False))
        self.dfilter = Gtk.Entry(hexpand=True, placeholder_text="filtre Wireshark : ex. http.request or dns.qry.name contains \"bj\"")
        self.dfilter.connect("activate", lambda *_: self.apply_filter())
        fbar.append(self.dfilter)
        apply_btn = Gtk.Button(label="Appliquer")
        apply_btn.connect("clicked", lambda *_: self.apply_filter())
        fbar.append(apply_btn)
        clear_btn = Gtk.Button(icon_name="edit-clear-symbolic", tooltip_text="Effacer le filtre")
        clear_btn.connect("clicked", lambda *_: (self.dfilter.set_text(""), self.apply_filter()))
        fbar.append(clear_btn)
        self.view.add_top_bar(fbar)

        # ---- liste des paquets
        self.store = Gio.ListStore(item_type=Pkt)
        self.filter = Gtk.CustomFilter.new(self._match)
        self.filtered = Gtk.FilterListModel(model=self.store, filter=self.filter)
        self.selection = Gtk.SingleSelection(model=self.filtered, autoselect=False)
        self.selection.connect("notify::selected-item", self._selected)
        self.cv = Gtk.ColumnView(model=self.selection, show_row_separators=False, reorderable=False)
        self.cv.add_css_class("packets")
        for title, key, width, expand in COLUMNS:
            fac = Gtk.SignalListItemFactory()
            fac.connect("setup", self._setup_cell, key)
            fac.connect("bind", self._bind_cell, key)
            col = Gtk.ColumnViewColumn(title=title, factory=fac, resizable=True, expand=expand)
            col.set_fixed_width(width)
            self.cv.append_column(col)
        self.autoscroll = True
        list_sw = Gtk.ScrolledWindow(vexpand=True)
        list_sw.set_child(self.cv)
        self.list_sw = list_sw
        self.empty = Adw.StatusPage(icon_name="network-transmit-receive-symbolic", title="Aucune capture",
                                    description="Choisissez une interface puis « Démarrer la capture », "
                                                "ou ouvrez un fichier .pcap / .pcapng.")
        self.list_stack = Gtk.Stack()
        self.list_stack.add_named(self.empty, "empty")
        self.list_stack.add_named(list_sw, "list")

        # ---- détail du paquet
        self.detail = Gtk.TextView(editable=False, monospace=True, cursor_visible=False,
                                   wrap_mode=Gtk.WrapMode.NONE, top_margin=8, left_margin=12)
        self.detail.add_css_class("detail-text")
        dsw = Gtk.ScrolledWindow()
        dsw.set_child(self.detail)
        dsw.set_size_request(-1, 220)
        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, wide_handle=True)
        paned.set_start_child(self.list_stack)
        paned.set_end_child(dsw)
        paned.set_position(470)

        # ---- panneau latéral : statistiques et alertes
        side = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        side.add_css_class("side")
        kp = Gtk.Box(spacing=8, homogeneous=True)
        b1, self.k_pkts = kpi("0", "Paquets")
        b2, self.k_bytes = kpi("0 o", "Volume")
        b3, self.k_rate = kpi("0", "Paquets/s")
        for b in (b1, b2, b3):
            kp.append(b)
        side.append(kp)
        side.append(section("Alertes"))
        self.alert_list = boxed_list()
        side.append(self.alert_list)
        side.append(section("Protocoles"))
        self.bar_proto = BarList(8)
        side.append(self.bar_proto)
        side.append(section("Adresses les plus actives"))
        self.bar_talk = BarList(6, human_bytes)
        side.append(self.bar_talk)
        side.append(section("Conversations"))
        self.bar_conv = BarList(6, human_bytes)
        side.append(self.bar_conv)
        side.append(section("Noms DNS demandés"))
        self.bar_dns = BarList(8)
        side.append(self.bar_dns)
        side.append(section("Sites HTTPS (SNI)"))
        self.bar_sni = BarList(8)
        side.append(self.bar_sni)
        split = Adw.OverlaySplitView(sidebar_position=Gtk.PackType.END, min_sidebar_width=340, max_sidebar_width=420)
        split.set_content(paned)
        split.set_sidebar(scrolled(side))
        self.toggle_side.bind_property("active", split, "show-sidebar",
                                       GObject.BindingFlags.SYNC_CREATE | GObject.BindingFlags.BIDIRECTIONAL)
        self.view.set_content(split)

        bar = Gtk.Box(spacing=16)
        bar.add_css_class("statusbar")
        self.status = label("Prêt.", mask=False)
        bar.append(self.status)
        self.view.add_bottom_bar(bar)

        ok, why = traffic.can_capture()
        if not ok:
            self.cap_btn.set_sensitive(False)
            self.status.set_label(why)
        GLib.timeout_add(1000, self._tick)

    # ---------------------------------------------------------------- cellules
    def _setup_cell(self, _f, item, key):
        lbl = Gtk.Label(xalign=0, ellipsize=3)
        lbl.set_use_markup(False)
        if key == "proto":
            lbl.set_xalign(0.5)
            lbl.set_halign(Gtk.Align.START)
        item.set_child(lbl)

    def _bind_cell(self, _f, item, key):
        d = item.get_item().d
        lbl = item.get_child()
        if key == "t":
            lbl.set_label(f"{d['t']:.3f}")
        elif key in ("src", "dst"):
            port = d["sport"] if key == "src" else d["dport"]
            lbl.set_label(shown(d[key] + (f":{port}" if port else "")))
        elif key == "proto":
            lbl.set_label(d["proto"])
            lbl.set_css_classes(["proto", proto_class(d["proto"], bool(d.get("auth")))])
        else:
            lbl.set_label(shown(str(d[key])))

    def _match(self, item) -> bool:
        return self.matching is None or item.d["n"] in self.matching

    # ---------------------------------------------------------------- capture
    def toggle(self):
        if self.capture and self.capture.running:
            self.capture.stop()
            return
        if not self.attested:
            self._ask_attestation()
            return
        bpf = self.bpf.get_text().strip()
        err = traffic.check_filter(bpf, display=False) if bpf else ""
        if err:
            self.toast(f"Filtre de capture invalide : {err}", 6)
            return
        iface = self.ifaces[self.iface_dd.get_selected()]
        self._begin(traffic.Capture(iface, bpf, on_batch=self._on_batch, on_end=self._on_end))
        _journal(f"CAPTURE interface={iface} filtre={bpf!r} fichier={self.capture.path.name} par={getpass.getuser()}")

    def _begin(self, cap: traffic.Capture):
        self.store.remove_all()
        self.matching = None
        self.dfilter.set_text("")
        self.detail.get_buffer().set_text("")
        self.capture = cap
        self.started = time.monotonic()
        cap.start()
        self.list_stack.set_visible_child_name("list")
        if not cap.source:
            self.cap_btn.set_label("Arrêter")
            self.cap_btn.remove_css_class("suggested-action")
            self.cap_btn.add_css_class("recording")
            self.iface_dd.set_sensitive(False)
            self.bpf.set_sensitive(False)
        self.status.set_label(shown(f"Lecture de {cap.path.name}…" if cap.source else f"Capture sur {cap.iface}…"))

    def _ask_attestation(self):
        dlg = Adw.AlertDialog(heading="Capture du trafic réseau",
                              body="La capture peut contenir des données d'autres personnes. Elle n'est permise "
                                   "que sur un réseau que vous administrez, ou avec une autorisation écrite.\n\n"
                                   "Les mots de passe détectés sont masqués par hopOS ; le fichier de capture "
                                   "reste privé sur ce poste.")
        dlg.add_response("cancel", "Annuler")
        dlg.add_response("ok", "J'ai l'autorisation — démarrer")
        dlg.set_response_appearance("ok", Adw.ResponseAppearance.SUGGESTED)

        def done(_d, resp):
            if resp == "ok":
                self.attested = True
                _journal(f"ATTESTATION capture par={getpass.getuser()}")
                self.toggle()
        dlg.connect("response", done)
        dlg.present(self)

    def _on_batch(self, batch, alerts):
        GLib.idle_add(lambda: (self._add_batch(batch, alerts), False)[1])

    def _add_batch(self, batch, alerts):
        if self.store.get_n_items() < MAX_ROWS:
            self.store.splice(self.store.get_n_items(), 0, [Pkt(d) for d in batch])
        if self.autoscroll and self.capture and not self.capture.source:
            adj = self.list_sw.get_vadjustment()
            if adj.get_value() + adj.get_page_size() >= adj.get_upper() - 80:
                GLib.idle_add(lambda: (adj.set_value(adj.get_upper()), False)[1])
        for key in alerts:
            a = self.capture.stats.alerts.get(key) if self.capture else None
            if a and a["severity"] in ("critique", "haute"):
                self.toast(f"⚠ {a['title']}", 5)

    def _on_end(self, cap):
        GLib.idle_add(lambda: (self._ended(cap), False)[1])

    def _ended(self, cap):
        self.cap_btn.set_label("Démarrer la capture")
        self.cap_btn.remove_css_class("recording")
        self.cap_btn.add_css_class("suggested-action")
        self.iface_dd.set_sensitive(True)
        self.bpf.set_sensitive(True)
        self._refresh_stats()
        msg = f"{cap.stats.packets} paquets · {human_bytes(cap.stats.bytes)} · fichier {cap.path.name}"
        if cap.error:
            msg += f" · {cap.error}"
        self.status.set_label(shown(msg))

    def _tick(self):
        if self.capture:
            self._refresh_stats()
        return True

    def _refresh_stats(self):
        st = self.capture.stats
        snap = st.snapshot()
        self.k_pkts.set_label(f"{snap['packets']:,}".replace(",", " "))
        self.k_bytes.set_label(human_bytes(snap["bytes"]))
        dur = max(1e-6, time.monotonic() - self.started)
        self.k_rate.set_label(f"{snap['packets'] / dur:.0f}" if self.capture.running else "—")
        self.bar_proto.set_items(snap["protocols"])
        self.bar_talk.set_items(snap["talkers"])
        self.bar_conv.set_items(snap["conversations"])
        self.bar_dns.set_items(snap["dns"])
        self.bar_sni.set_items(snap["sni"])
        if len(snap["alerts"]) != getattr(self, "_alert_count", -1) or self.capture.running:
            self._alert_count = len(snap["alerts"])
            clear(self.alert_list)
            order = {"critique": 0, "haute": 1, "moyenne": 2, "faible": 3, "info": 4}
            for a in sorted(snap["alerts"], key=lambda a: order.get(a["severity"], 9)):
                row = Adw.ExpanderRow()
                row.set_use_markup(False)
                row.set_title(a["title"])
                row.set_subtitle(f"{a['count']} paquet(s)")
                row.add_prefix(pill(a["severity"]))
                body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
                body.add_css_class("finding-body")
                body.append(label(a["detail"], wrap=True))
                body.append(label("Correction : " + a["fix"], ("fix",), wrap=True))
                body.append(label("\n".join(a["where"]), ("evidence",), wrap=True, selectable=True))
                row.add_row(body)
                self.alert_list.append(row)
            if not snap["alerts"]:
                self.alert_list.append(Adw.ActionRow(title="Aucun trafic à risque détecté"))
        if self.capture.running:
            n = self.filtered.get_n_items()
            self.status.set_label(shown(f"● Capture sur {self.capture.iface} — {snap['packets']} paquets"
                                        + (f" ({n} affichés)" if self.matching is not None else "")))

    # ---------------------------------------------------------------- détail et filtres
    def _selected(self, sel, _p):
        item = sel.get_selected_item()
        if not item or not self.capture:
            return
        n = item.d["n"]
        path = self.capture.path
        buf = self.detail.get_buffer()
        buf.set_text("Décodage…")

        def work():
            text = traffic.frame_detail(path, n) or "Détail indisponible (paquet pas encore écrit sur le disque)."
            GLib.idle_add(lambda: (buf.set_text(shown(text)), False)[1])
        threading.Thread(target=work, daemon=True).start()

    def apply_filter(self):
        expr = self.dfilter.get_text().strip()
        self.dfilter.remove_css_class("valid")
        self.dfilter.remove_css_class("invalid")
        if not expr:
            self.matching = None
            self.filter.changed(Gtk.FilterChange.LESS_STRICT)
            return
        if not self.capture:
            self.toast("Aucune capture à filtrer.")
            return
        path = self.capture.path

        def work():
            res = traffic.display_filter(path, expr)
            GLib.idle_add(lambda: (self._filtered(res), False)[1])
        threading.Thread(target=work, daemon=True).start()

    def _filtered(self, res):
        if isinstance(res, str):
            self.dfilter.add_css_class("invalid")
            self.toast(f"Filtre invalide : {res}", 6)
            return
        self.dfilter.add_css_class("valid")
        self.matching = res
        self.filter.changed(Gtk.FilterChange.DIFFERENT)
        self.status.set_label(f"{len(res)} paquet(s) correspondent au filtre.")

    # ---------------------------------------------------------------- fichiers
    def open_file(self):
        flt = Gtk.FileFilter()
        flt.set_name("Captures réseau (.pcap, .pcapng)")
        for pat in ("*.pcap", "*.pcapng", "*.cap"):
            flt.add_pattern(pat)
        filters = Gio.ListStore(item_type=Gtk.FileFilter)
        filters.append(flt)
        dlg = Gtk.FileDialog(title="Ouvrir une capture", filters=filters)
        if traffic.CAPTURE_DIR.is_dir():
            dlg.set_initial_folder(Gio.File.new_for_path(str(traffic.CAPTURE_DIR)))

        def done(d, r):
            try:
                f = d.open_finish(r)
            except GLib.Error:
                return
            if self.capture and self.capture.running:
                self.capture.stop()
            try:
                self._begin(traffic.Capture("", source=Path(f.get_path()), on_batch=self._on_batch, on_end=self._on_end))
            except ValueError as exc:
                self.toast(str(exc))
        dlg.open(self, None, done)

    def save_file(self):
        if not self.capture or not self.capture.path.exists():
            self.toast("Aucune capture à enregistrer.")
            return
        src = self.capture.path
        dlg = Gtk.FileDialog(title="Enregistrer la capture", initial_name=src.name)

        def done(d, r):
            try:
                f = d.save_finish(r)
            except GLib.Error:
                return
            dst = Path(f.get_path())
            shutil.copyfile(src, dst)
            os.chmod(dst, 0o600)
            self.toast("Capture enregistrée (format pcapng, lisible par Wireshark).")
        dlg.save(self, None, done)

    def open_wireshark(self):
        if not self.capture or not self.capture.path.exists():
            self.toast("Aucune capture à ouvrir.")
            return
        exe = shutil.which("wireshark")
        if not exe:
            self.toast("Wireshark n'est pas installé.")
            return
        subprocess.Popen([exe, "-r", str(self.capture.path)], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

    def filter_help(self):
        dlg = Adw.AlertDialog(heading="Filtres", body=(
            "Filtre de CAPTURE (avant de démarrer, syntaxe BPF) :\n"
            "  host 192.168.1.10   ·   tcp port 443   ·   not arp   ·   udp port 53\n\n"
            "Filtre d'AFFICHAGE (pendant ou après, syntaxe Wireshark) :\n"
            "  http.request   ·   dns.qry.name contains \"bj\"   ·   ip.addr == 10.0.0.5\n"
            "  tcp.flags.syn == 1 && tcp.flags.ack == 0   ·   tls.handshake.type == 1\n"
            "  ftp || telnet || pop || imap   (protocoles en clair)"))
        dlg.add_response("ok", "Compris")
        dlg.present(self)


def main(argv=None) -> int:
    return run(APP_ID, TrafficWindow)

"""Trafic : capture et analyse de paquets (moteur Wireshark / tshark), sans droits root.

La capture passe par dumpcap (groupe « wireshark »). Chaque paquet est décodé par les
dissecteurs de Wireshark ; l'interface reçoit un résumé par lot, des statistiques en
direct et des ALERTES (identifiants en clair, protocoles non chiffrés).
Les secrets détectés sont MASQUÉS : seul le fait qu'ils circulent en clair est signalé.
Les fichiers de capture (pcapng) sont privés (0600) dans ~/.local/share/hopos/trafic.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from .netinfo import C_ENV, clean_text

CAPTURE_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "hopos" / "trafic"
MAX_SECONDS = 3600
MAX_PACKETS = 2_000_000

FIELDS = [
    "frame.number", "frame.time_relative", "eth.src", "eth.dst", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "_ws.col.protocol", "frame.len", "_ws.col.info",
    "dns.qry.name", "tls.handshake.extensions_server_name", "http.host", "http.request.method",
    "http.authorization", "ftp.request.command", "pop.request.command", "imap.request", "smtp.req.command",
    "tcp.flags.syn", "tcp.flags.ack",
]
CLEAR_PROTOS = {
    "TELNET": ("haute", "Session Telnet en clair", "Tout ce qui est tapé (dont le mot de passe) est lisible."),
    "FTP": ("haute", "FTP en clair", "Identifiants et fichiers transitent sans chiffrement."),
    "POP": ("moyenne", "Messagerie POP3 en clair", "Identifiants de messagerie lisibles."),
    "IMAP": ("moyenne", "Messagerie IMAP en clair", "Identifiants et courriels lisibles."),
    "SMTP": ("faible", "SMTP sans chiffrement", "Courriels lisibles en transit."),
    "HTTP": ("faible", "Navigation HTTP non chiffrée", "Pages et formulaires lisibles et modifiables en route."),
    "SNMP": ("moyenne", "SNMP (v1/v2c) en clair", "La chaîne de communauté sert de mot de passe et circule en clair."),
    "TFTP": ("moyenne", "TFTP (sans authentification)", "Transferts de fichiers sans contrôle d'accès."),
    "LLMNR": ("faible", "LLMNR actif", "Permet l'empoisonnement de noms et le vol de hachés NTLM (Responder)."),
    "NBNS": ("faible", "NetBIOS (NBNS) actif", "Permet l'empoisonnement de noms et le vol de hachés NTLM."),
}
FIX = {
    "TELNET": "Remplacer Telnet par SSH.", "FTP": "Utiliser SFTP ou FTPS.",
    "POP": "Utiliser POP3S (port 995).", "IMAP": "Utiliser IMAPS (port 993).",
    "SMTP": "Activer STARTTLS / SMTPS.", "HTTP": "Passer les services en HTTPS.",
    "SNMP": "Passer en SNMPv3 (authPriv) ou désactiver SNMP.", "TFTP": "Utiliser SFTP/SCP.",
    "LLMNR": "Désactiver LLMNR par stratégie de groupe.", "NBNS": "Désactiver NetBIOS sur TCP/IP.",
}


def interfaces() -> list[tuple[str, str]]:
    """[(nom, description)] des interfaces capturables."""
    if not shutil.which("tshark"):
        return []
    out = subprocess.run(["tshark", "-D"], capture_output=True, text=True, env=C_ENV, timeout=15,
                         stdin=subprocess.DEVNULL, check=False).stdout
    res = []
    for line in out.splitlines():
        m = re.match(r"\d+\.\s+(\S+)(?:\s+\((.*)\))?", line)
        if m and not m.group(1).startswith(("ciscodump", "dpauxmon", "randpkt", "sdjournal", "sshdump",
                                            "udpdump", "wifidump", "etwdump", "androiddump")):
            res.append((m.group(1), m.group(2) or ""))
    return res


def can_capture() -> tuple[bool, str]:
    if not shutil.which("tshark"):
        return False, "tshark n'est pas installé (paquet tshark)."
    try:
        import grp
        members = grp.getgrnam("wireshark")
        if os.geteuid() != 0 and members.gr_gid not in os.getgroups():
            return False, ("Votre compte n'est pas dans le groupe « wireshark ». "
                           "Exécutez : sudo usermod -aG wireshark $USER puis reconnectez-vous.")
    except KeyError:
        pass
    return True, ""


_FILTER_OK = re.compile(r"^[A-Za-z0-9 .:/_\-()!=<>&|\[\]\"',~*+]{0,300}$")


def check_filter(expr: str, display: bool) -> str:
    """Valide un filtre (capture BPF ou affichage Wireshark) ; renvoie « » ou le message d'erreur."""
    expr = expr.strip()
    if not expr:
        return ""
    if not _FILTER_OK.match(expr):
        return "Caractères non autorisés dans le filtre."
    if display:
        CAPTURE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        empty = CAPTURE_DIR / ".vide.pcap"
        if not empty.exists():  # en-tête pcap sans paquet : sert à valider la syntaxe
            empty.write_bytes(bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
        argv = ["tshark", "-Y", expr, "-r", str(empty)]
    else:
        iface = (interfaces() or [("any", "")])[0][0]
        argv = ["dumpcap", "-i", iface, "-f", expr, "-d"]
    p = subprocess.run(argv, capture_output=True, text=True, env=C_ENV, timeout=15,
                       stdin=subprocess.DEVNULL, check=False)
    err = p.stderr
    if p.returncode != 0 or "invalid capture filter" in err.lower() or "isn't a valid" in err:
        lines = [x for x in err.strip().splitlines() if x.strip()]
        why = next((x for x in lines if "isn't a valid" in x or "Unexpected" in x or "syntax" in x.lower()),
                   lines[-1] if lines else "Filtre invalide")
        return clean_text(why, 200)
    return ""


class Stats:
    """Statistiques cumulées et alertes de la capture en cours."""

    def __init__(self):
        self.packets = 0
        self.bytes = 0
        self.protocols: Counter = Counter()
        self.talkers: Counter = Counter()          # octets par adresse
        self.conversations: Counter = Counter()    # octets par paire
        self.dns: Counter = Counter()
        self.sni: Counter = Counter()
        self.http_hosts: Counter = Counter()
        self.alerts: dict[str, dict] = {}
        self.syn_targets: dict[str, set] = defaultdict(set)

    def _alert(self, key: str, severity: str, title: str, detail: str, fix: str, where: str):
        a = self.alerts.get(key)
        if a is None:
            a = self.alerts[key] = {"id": key, "severity": severity, "title": title, "detail": detail,
                                    "fix": fix, "count": 0, "where": set(), "first": time.time()}
        a["count"] += 1
        if len(a["where"]) < 12:
            a["where"].add(where)

    def add(self, p: dict) -> list[str]:
        """Comptabilise un paquet ; renvoie les clés d'alertes NOUVELLES."""
        before = set(self.alerts)
        self.packets += 1
        self.bytes += p["len"]
        proto = p["proto"]
        self.protocols[proto] += 1
        src, dst = p["src"], p["dst"]
        if src:
            self.talkers[src] += p["len"]
        if src and dst:
            self.conversations[tuple(sorted((src, dst)))] += p["len"]
        if p.get("dns"):
            self.dns[p["dns"]] += 1
        if p.get("sni"):
            self.sni[p["sni"]] += 1
        if p.get("host"):
            self.http_hosts[p["host"]] += 1
        where = f"{src} → {dst}" if src and dst else (src or dst)
        up = proto.upper()
        base = "POP" if up.startswith("POP") else "IMAP" if up.startswith("IMAP") else up
        if base in CLEAR_PROTOS:
            sev, title, detail = CLEAR_PROTOS[base]
            self._alert(f"clear-{base}", sev, title, detail, FIX[base], where)
        if p.get("auth"):
            self._alert(f"cred-{p['auth']}", "critique", f"Identifiants transmis en clair ({p['auth']})",
                        "Un mot de passe ou un jeton d'authentification a circulé sans chiffrement. "
                        "La valeur n'est pas affichée par hopOS.",
                        "Changer le mot de passe concerné et chiffrer le service (TLS, SSH).", where)
        if p.get("syn") and src and dst and p.get("dport"):
            seen = self.syn_targets[src]
            if len(seen) < 200:
                seen.add((dst, p["dport"]))
            if len(seen) == 60:
                self._alert(f"scan-{src}", "haute", f"Balayage de ports depuis {src}",
                            "Cette machine contacte un grand nombre de ports ou d'hôtes différents : "
                            "signature d'un scan (nmap, ver, malware).",
                            "Identifier la machine et vérifier qu'il s'agit d'un audit autorisé.", where)
        return [k for k in self.alerts if k not in before]

    def snapshot(self) -> dict:
        def top(c: Counter, n=10):
            return [[k if isinstance(k, str) else " ↔ ".join(k), v] for k, v in c.most_common(n)]
        alerts = []
        for a in self.alerts.values():
            alerts.append({**a, "where": sorted(a["where"])})
        return {"packets": self.packets, "bytes": self.bytes, "protocols": top(self.protocols, 14),
                "talkers": top(self.talkers), "conversations": top(self.conversations),
                "dns": top(self.dns, 15), "sni": top(self.sni, 15), "http_hosts": top(self.http_hosts),
                "alerts": alerts}


def _parse(line: str) -> dict | None:
    cols = line.rstrip("\n").split("\t")
    if len(cols) < len(FIELDS):
        cols += [""] * (len(FIELDS) - len(cols))
    v = dict(zip(FIELDS, cols))
    try:
        num = int(v["frame.number"])
    except ValueError:
        return None
    auth = ""
    if v["http.authorization"]:
        auth = "HTTP " + v["http.authorization"].split(" ", 1)[0][:12]
    elif v["ftp.request.command"].upper() == "PASS":
        auth = "FTP"
    elif v["pop.request.command"].upper() == "PASS":
        auth = "POP3"
    elif re.search(r"\bLOGIN\b", v["imap.request"], re.I):
        auth = "IMAP"
    elif v["smtp.req.command"].upper() == "AUTH":
        auth = "SMTP"
    sport = v["tcp.srcport"] or v["udp.srcport"]
    dport = v["tcp.dstport"] or v["udp.dstport"]
    info = v["_ws.col.info"]
    if auth:  # ne jamais afficher un secret dans la liste
        info = re.sub(r"(?i)(PASS|LOGIN|AUTH|Authorization:)\s+.*", r"\1 ••••••", info)
    return {
        "n": num, "t": float(v["frame.time_relative"] or 0),
        "src": v["ip.src"] or v["ipv6.src"] or v["eth.src"], "dst": v["ip.dst"] or v["ipv6.dst"] or v["eth.dst"],
        "sport": sport, "dport": dport, "proto": clean_text(v["_ws.col.protocol"], 24) or "?",
        "len": int(v["frame.len"] or 0), "info": clean_text(info, 220),
        "dns": clean_text(v["dns.qry.name"].split(",")[0], 120), "sni": clean_text(v["tls.handshake.extensions_server_name"], 120),
        "host": clean_text(v["http.host"], 120), "auth": auth,
        "syn": v["tcp.flags.syn"] in ("1", "True") and v["tcp.flags.ack"] in ("0", "False"),
    }


class Capture:
    """Capture en direct : `on_batch(paquets, nouvelles_alertes)` est appelé ≈ 4 fois par seconde."""

    def __init__(self, iface: str, bpf: str = "", seconds: int = 0, max_packets: int = 0,
                 on_batch=None, on_end=None, source: Path | None = None):
        self.source = Path(source) if source else None
        if self.source:
            if not self.source.is_file():
                raise ValueError("Fichier de capture introuvable.")
            self.path = self.source
        else:
            if not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,32}", iface):
                raise ValueError("Interface invalide.")
            CAPTURE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            self.path = CAPTURE_DIR / f"capture-{stamp}-{iface.replace(':', '_')}.pcapng"
        self.iface, self.bpf = iface, bpf.strip()
        self.seconds = max(0, min(int(seconds), MAX_SECONDS))
        self.max_packets = max(0, min(int(max_packets), MAX_PACKETS))
        self.on_batch, self.on_end = on_batch, on_end
        self.stats = Stats()
        self.proc: subprocess.Popen | None = None
        self.error = ""
        self.started = time.time()

    def start(self) -> None:
        if self.source:
            argv = ["tshark", "-r", str(self.source), "-n"]
        else:
            argv = ["tshark", "-i", self.iface, "-l", "-n", "-P", "-w", str(self.path)]
        argv += ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=f", "-E", "quote=n"]
        for f in FIELDS:
            argv += ["-e", f]
        if self.bpf and not self.source:
            argv += ["-f", self.bpf]
        if self.seconds:
            argv += ["-a", f"duration:{self.seconds}"]
        if self.max_packets:
            argv += ["-c", str(self.max_packets)]
        old = os.umask(0o077)
        try:
            self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                         stdin=subprocess.DEVNULL, env={**C_ENV, "HOME": str(Path.home())},
                                         bufsize=1, errors="replace")
        finally:
            os.umask(old)
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._errors, daemon=True).start()

    def _errors(self):
        for line in self.proc.stderr:  # type: ignore[union-attr]
            line = line.strip()
            if line and not line.startswith(("Capturing on", "Running as")) and not re.match(r"^\d+ packets? ", line):
                self.error = clean_text(line, 300)

    def _read(self):
        batch: list[dict] = []
        new_alerts: list[str] = []
        last = time.monotonic()
        for line in self.proc.stdout:  # type: ignore[union-attr]
            p = _parse(line)
            if p:
                new_alerts += self.stats.add(p)
                p.pop("syn", None)
                batch.append(p)
            if batch and (time.monotonic() - last > 0.25 or len(batch) >= 500):
                self._flush(batch, new_alerts)
                batch, new_alerts, last = [], [], time.monotonic()
        self._flush(batch, new_alerts)
        self.proc.wait()
        if self.on_end:
            self.on_end(self)

    def _flush(self, batch, alerts):
        if self.on_batch and (batch or alerts):
            self.on_batch(batch, alerts)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None


def frame_detail(pcap: Path, number: int) -> str:
    """Arbre complet des couches + vidage hexadécimal d'un paquet (comme le volet de Wireshark)."""
    if not pcap.is_file() or not isinstance(number, int) or number < 1:
        return ""
    p = subprocess.run(["tshark", "-r", str(pcap), "-n", "-Y", f"frame.number == {number}", "-V", "-x"],
                       capture_output=True, text=True, env=C_ENV, timeout=30, stdin=subprocess.DEVNULL,
                       check=False, errors="replace")
    text = p.stdout
    # Masque les secrets connus dans l'arbre détaillé
    text = re.sub(r"(?im)^(\s*(?:Authorization|Credentials|Request arg|Password|PASS)\b[^:]*:\s*).*$",
                  r"\1•••••• (masqué par hopOS)", text)
    return text[:200_000]


def display_filter(pcap: Path, expr: str) -> set[int] | str:
    """Numéros des paquets correspondant à un filtre d'affichage Wireshark (ou message d'erreur)."""
    err = check_filter(expr, display=True)
    if err:
        return err
    p = subprocess.run(["tshark", "-r", str(pcap), "-n", "-Y", expr, "-T", "fields", "-e", "frame.number"],
                       capture_output=True, text=True, env=C_ENV, timeout=120, stdin=subprocess.DEVNULL,
                       check=False)
    if p.returncode != 0 and p.stderr.strip():
        return clean_text(p.stderr.strip().splitlines()[-1], 200)
    return {int(x) for x in p.stdout.split() if x.isdigit()}


def list_captures() -> list[Path]:
    if not CAPTURE_DIR.is_dir():
        return []
    return sorted(CAPTURE_DIR.glob("capture-*.pcapng"), reverse=True)[:100]

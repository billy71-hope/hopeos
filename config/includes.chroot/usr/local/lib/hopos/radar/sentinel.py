"""Sentinelle : surveillance DÉFENSIVE continue du réseau connecté (dans le service root).

Écoute passive (tshark, filtre restreint à ARP, DHCP et aux connexions entrantes vers ce
poste) — aucun paquet n'est émis. Détecte :
- usurpation ARP de la passerelle ou d'un autre hôte (attaque de l'homme du milieu) ;
- une adresse MAC qui revendique de nombreuses IP (outil d'empoisonnement ARP) ;
- un serveur DHCP pirate ;
- un balayage ARP du réseau ou un scan de ports / ping visant ce poste ;
- tout nouvel appareil après la période d'apprentissage.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from . import netinfo, store
from .protocol import RadarError

LEARN_SECONDS = 120
COOLDOWN = 600
DIR = store.STATE_DIR / "sentinelle"
FIELDS = ["frame.time_epoch", "eth.src", "arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4",
          "arp.dst.proto_ipv4", "dhcp.option.dhcp", "dhcp.option.dhcp_server_id", "ip.src", "ip.dst",
          "tcp.dstport", "icmp.type", "dhcp.option.hostname"]
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def _load(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _save(path: Path, data) -> None:
    DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


class Sentinel:
    def __init__(self, emit):
        self.emit = emit
        self.lock = threading.RLock()
        self.cfg = _load(DIR / "config.json", {"enabled": True})
        self.net: dict | None = None
        self.proc: subprocess.Popen | None = None
        self.since = 0.0
        self.packets = 0
        self.devices: dict[str, dict] = {}
        self.alerts: deque = deque(_load(DIR / "alerts.json", [])[-500:], maxlen=500)
        self.ip_mac: dict[str, tuple[str, float]] = {}
        self.dhcp_servers: set[str] = set()
        self.last_alert: dict[str, float] = {}
        self.win_arp_req: dict[str, deque] = defaultdict(lambda: deque(maxlen=400))
        self.win_claims: dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        self.win_syn: dict[str, deque] = defaultdict(lambda: deque(maxlen=400))
        self.win_icmp: dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        self._dirty = 0.0

    # ---------------------------------------------------------------- cycle de vie
    def on_network(self, net: dict | None) -> None:
        with self.lock:
            self._stop()
            self.net = net
            self.ip_mac.clear()
            self.dhcp_servers.clear()
            self.devices = _load(DIR / f"known-{net['net_id']}.json", {}) if net else {}
            if net and net.get("gateway") and net.get("gateway_mac"):
                self.ip_mac[net["gateway"]] = (net["gateway_mac"], time.time())
                self.dhcp_servers.add(net["gateway"])
            if net and self.cfg.get("enabled"):
                self._start()
        self.emit({"event": "sentinel_state", **self.status(brief=True)})

    def _start(self) -> None:
        net = self.net
        own = net.get("address", "").split("/")[0]
        if not re.fullmatch(r"[0-9.]{7,15}", own or ""):
            return
        bpf = (f"arp or (udp and (port 67 or port 68)) or "
               f"(dst host {own} and ((tcp[tcpflags] & (tcp-syn|tcp-ack)) == tcp-syn or icmp[icmptype] == 8))")
        argv = ["tshark", "-i", net["iface"], "-l", "-n", "-p", "-f", bpf, "-T", "fields",
                "-E", "separator=/t", "-E", "occurrence=f"]
        for f in FIELDS:
            argv += ["-e", f]
        home = store.STATE_DIR / "tshark"
        home.mkdir(mode=0o700, exist_ok=True)
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                     stdin=subprocess.DEVNULL, env={**netinfo.C_ENV, "HOME": str(home)},
                                     bufsize=1, errors="replace")
        self.since = time.time()
        self.packets = 0
        threading.Thread(target=self._read, args=(self.proc,), daemon=True).start()

    def _stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    # ---------------------------------------------------------------- analyse
    def _read(self, proc: subprocess.Popen) -> None:
        for line in proc.stdout:  # type: ignore[union-attr]
            cols = line.rstrip("\n").split("\t")
            if len(cols) < len(FIELDS):
                cols += [""] * (len(FIELDS) - len(cols))
            try:
                with self.lock:
                    if proc is not self.proc:
                        return
                    self._packet(dict(zip(FIELDS, cols)))
            except Exception:  # noqa: BLE001 — un paquet malformé ne doit pas arrêter la surveillance
                continue
        with self.lock:
            if proc is self.proc and self.cfg.get("enabled"):
                self.proc = None
                self.emit({"event": "sentinel_state", **self.status(brief=True)})

    def _packet(self, v: dict) -> None:
        now = time.time()
        self.packets += 1
        net = self.net or {}
        own_mac = (net.get("own_mac") or "").lower()
        own_ip = (net.get("address") or "").split("/")[0]
        learning = now - self.since < LEARN_SECONDS
        src_mac = (v["arp.src.hw_mac"] or v["eth.src"]).lower()

        if src_mac and MAC_RE.match(src_mac) and src_mac != own_mac:
            ip = v["arp.src.proto_ipv4"] or (v["ip.src"] if v["ip.src"] != "0.0.0.0" else "")
            self._device(src_mac, ip, v["dhcp.option.hostname"], learning)

        # ---- ARP
        if v["arp.opcode"]:
            ip, mac = v["arp.src.proto_ipv4"], src_mac
            if ip and ip != "0.0.0.0" and mac != own_mac:
                prev = self.ip_mac.get(ip)
                if prev and prev[0] != mac:
                    gw = ip == net.get("gateway")
                    self._alert(
                        f"arp-{ip}-{mac}", "critique" if gw else "haute",
                        "Usurpation de la passerelle (ARP spoofing)" if gw else f"Conflit ARP sur {ip}",
                        (f"L'adresse {ip} ({'passerelle' if gw else 'hôte'}) était associée à {prev[0]} et est "
                         f"maintenant revendiquée par {mac} ({netinfo.vendor(mac)}). C'est la signature d'une "
                         "attaque de l'homme du milieu qui détourne le trafic." if gw else
                         f"{ip} est revendiquée par {mac} alors qu'elle appartenait à {prev[0]} : usurpation "
                         "ARP ou conflit d'adresses."),
                        "Débrancher/identifier l'appareil fautif, activer la protection ARP (DAI) sur le "
                        "commutateur, utiliser un VPN en attendant.", mac, ip)
                if not prev or prev[0] == mac or ip != net.get("gateway"):
                    self.ip_mac[ip] = (mac, now)
                claims = self.win_claims[mac]
                claims.append((now, ip))
                ips = {i for t, i in claims if now - t < 60}
                if len(ips) >= 6:
                    self._alert(f"claims-{mac}", "haute", "Une machine revendique de nombreuses adresses IP",
                                f"{mac} ({netinfo.vendor(mac)}) s'annonce pour {len(ips)} IP en une minute : "
                                "outil d'empoisonnement ARP probable (ettercap, bettercap…).",
                                "Identifier et isoler la machine ; activer DAI/port-security.", mac, "")
            if v["arp.opcode"] == "1" and mac != own_mac:
                win = self.win_arp_req[mac]
                win.append((now, v["arp.dst.proto_ipv4"]))
                targets = {i for t, i in win if now - t < 30}
                if len(targets) >= 40:
                    self._alert(f"arpscan-{mac}", "moyenne", "Balayage ARP du réseau",
                                f"{mac} ({netinfo.vendor(mac)}) interroge {len(targets)} adresses en 30 s : "
                                "découverte du réseau (scan) en cours.",
                                "Vérifier qu'il s'agit d'un audit autorisé.", mac, v["arp.src.proto_ipv4"])

        # ---- DHCP
        mtype = v["dhcp.option.dhcp"]
        if mtype in ("2", "5"):  # OFFER / ACK
            server = v["dhcp.option.dhcp_server_id"] or v["ip.src"]
            if server and server not in self.dhcp_servers:
                if not self.dhcp_servers or learning:
                    self.dhcp_servers.add(server)
                else:
                    self._alert(f"dhcp-{server}", "critique", "Serveur DHCP pirate détecté",
                                f"{server} ({src_mac}, {netinfo.vendor(src_mac)}) distribue des adresses alors que "
                                f"le serveur légitime est {', '.join(sorted(self.dhcp_servers))}. Il peut "
                                "imposer une fausse passerelle ou de faux DNS.",
                                "Localiser et retirer l'appareil ; activer DHCP snooping sur le commutateur.",
                                src_mac, server)

        # ---- connexions entrantes vers ce poste
        if v["ip.dst"] == own_ip and v["ip.src"]:
            src = v["ip.src"]
            if v["tcp.dstport"]:
                win = self.win_syn[src]
                win.append((now, v["tcp.dstport"]))
                ports = {p for t, p in win if now - t < 30}
                if len(ports) >= 20:
                    self._alert(f"portscan-{src}", "haute", "Scan de ports contre ce poste",
                                f"{src} a tenté {len(ports)} ports différents en 30 secondes.",
                                "Vérifier le pare-feu (hopos status) et identifier l'origine.", src_mac, src)
            elif v["icmp.type"] == "8":
                win = self.win_icmp[src]
                win.append(now)
                if sum(1 for t in win if now - t < 10) >= 30:
                    self._alert(f"ping-{src}", "faible", "Rafale de pings vers ce poste",
                                f"{src} envoie de nombreuses requêtes ICMP.", "Surveiller ; filtrer si besoin.",
                                src_mac, src)

        if now - self._dirty > 30:
            self._dirty = now
            self._persist()

    def _device(self, mac: str, ip: str, hostname: str, learning: bool) -> None:
        now = time.time()
        d = self.devices.get(mac)
        if d is None:
            d = self.devices[mac] = {"mac": mac, "vendor": netinfo.vendor(mac), "ips": [], "name": "",
                                     "hostname": "", "first": now, "last": now,
                                     "approved": learning, "learned": learning}
            if not learning:
                self._alert(f"newdev-{mac}", "faible", "Nouvel appareil sur le réseau",
                            f"{mac} ({d['vendor']}){' — ' + ip if ip else ''} vient d'apparaître.",
                            "Si l'appareil est légitime, marquez-le comme connu dans Sentinelle.", mac, ip)
            self.emit({"event": "sentinel_device", "device": d})
        d["last"] = now
        if ip and ip not in d["ips"]:
            d["ips"] = (d["ips"] + [ip])[-5:]
        if hostname and not d["hostname"]:
            d["hostname"] = netinfo.clean_text(hostname, 60)

    def _alert(self, key, severity, title, detail, fix, mac="", ip="") -> None:
        now = time.time()
        if now - self.last_alert.get(key, 0) < COOLDOWN:
            return
        self.last_alert[key] = now
        alert = {"id": f"{int(now * 1000):x}", "time": now, "severity": severity, "title": title,
                 "detail": detail, "fix": fix, "mac": mac, "ip": ip,
                 "network": (self.net or {}).get("label", "")}
        self.alerts.append(alert)
        store.audit_log(f"SENTINELLE {severity.upper()} {title} mac={mac} ip={ip}")
        self.emit({"event": "sentinel_alert", "alert": alert})
        self._persist()

    def _persist(self) -> None:
        _save(DIR / "alerts.json", list(self.alerts))
        if self.net:
            _save(DIR / f"known-{self.net['net_id']}.json", self.devices)

    # ---------------------------------------------------------------- API du service
    def status(self, brief: bool = False) -> dict:
        with self.lock:
            st = {"enabled": bool(self.cfg.get("enabled")), "running": self.running,
                  "network": self.net, "since": self.since, "packets": self.packets,
                  "learning": self.running and time.time() - self.since < LEARN_SECONDS,
                  "learn_seconds": LEARN_SECONDS}
            if not brief:
                st["devices"] = sorted(self.devices.values(), key=lambda d: -d["last"])
                st["alerts"] = list(self.alerts)[-300:]
            return st

    def handle(self, op: str, req: dict, user: str) -> dict:
        if op == "sentinel_status":
            return self.status()
        if op == "sentinel_enable":
            enabled = req.get("enabled")
            if not isinstance(enabled, bool):
                raise RadarError("valeur oui/non attendue")
            with self.lock:
                self.cfg["enabled"] = enabled
                _save(DIR / "config.json", self.cfg)
            store.audit_log(f"SENTINELLE {'ACTIVÉE' if enabled else 'DÉSACTIVÉE'} par={user}")
            self.on_network(self.net)
            return self.status(brief=True)
        if op in ("sentinel_approve", "sentinel_forget"):
            mac = str(req.get("mac", "")).lower()
            if not MAC_RE.match(mac):
                raise RadarError("adresse MAC invalide")
            with self.lock:
                if op == "sentinel_forget":
                    self.devices.pop(mac, None)
                elif mac in self.devices:
                    self.devices[mac]["approved"] = True
                    name = req.get("name")
                    if isinstance(name, str):
                        self.devices[mac]["name"] = netinfo.clean_text(name.strip(), 60)
                self._persist()
            return {"ok": True}
        if op == "sentinel_clear":
            with self.lock:
                self.alerts.clear()
                self._persist()
            store.audit_log(f"SENTINELLE alertes effacées par={user}")
            return {"ok": True}
        raise RadarError("opération inconnue")

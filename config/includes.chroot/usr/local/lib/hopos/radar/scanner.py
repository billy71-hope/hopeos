"""Chaîne d'audit : découverte des appareils → ports et services → scripts de contrôle → analyse.

Aucune commande ne passe par un shell : arguments en liste, cibles validées (adresses IPv4
du sous-réseau connecté uniquement), délais bornés, annulation possible à tout moment.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import nmapxml, rules
from .netinfo import C_ENV, MAC_RE, vendor

# Scripts nmap utilisés : uniquement des catégories « safe » (vérifié dans script.db).
# Jamais de scripts « intrusive », « brute », « dos » ni « exploit ».
SAFE_SCRIPTS = [
    "ftp-anon", "ssl-cert", "smb-protocols", "smb2-security-mode", "smb-security-mode",
    "http-title", "http-server-header", "vnc-info", "rdp-enum-encryption", "redis-info",
    "mongodb-info", "mysql-info", "ms-sql-info", "nbstat", "telnet-encryption", "http-methods",
    "sslv2", "ssl-heartbleed", "smb-vuln-ms17-010", "ssl-poodle", "ssl-dh-params",
    "ssl-ccs-injection", "sshv1", "ssh2-enum-algos", "dns-recursion", "upnp-info", "snmp-info",
]

UDP_PORTS = "U:53,67,69,123,137,161,500,1900,5353"

PROFILES = {
    "rapide": {"label": "Rapide", "hint": "100 ports courants, sans scripts (≈ 1 min)",
               "ports": ["--top-ports", "100"], "version": ["-sV", "--version-light"],
               "os": False, "scripts": False, "udp": False},
    "standard": {"label": "Standard", "hint": "1 000 ports, services, système, contrôles de sécurité",
                 "ports": ["--top-ports", "1000"], "version": ["-sV"],
                 "os": True, "scripts": True, "udp": False},
    "approfondi": {"label": "Approfondi", "hint": "65 535 ports TCP + UDP essentiels (long)",
                   "ports": ["-p", "T:1-65535," + UDP_PORTS], "version": ["-sV"],
                   "os": True, "scripts": True, "udp": True},
}

PHASES = [  # (motif dans la sortie de nmap, début %, fin %)
    (re.compile(r"(SYN Stealth|Connect|UDP) Scan Timing"), 12, 55),
    (re.compile(r"Service scan Timing"), 55, 78),
    (re.compile(r"(NSE|Script Scan) Timing"), 78, 97),
]
PCT_RE = re.compile(r"About ([\d.]+)% done")


class Cancelled(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _privileged() -> bool:
    return os.geteuid() == 0


def _run_tracked(argv: list[str], cancel: threading.Event, on_line=None, timeout: float = 6 * 3600) -> int:
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            errors="replace", start_new_session=True, env=C_ENV)
    start = time.monotonic()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if cancel.is_set():
                raise Cancelled()
            if time.monotonic() - start > timeout:
                raise TimeoutError("délai dépassé")
            if on_line:
                on_line(line)
        return proc.wait(timeout=30)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


def _add(found: dict, rng, ip_text: str, mac: str, source: str) -> None:
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return
    if ip not in rng:
        return
    mac = (mac or "").lower()
    entry = found.setdefault(str(ip), {"ip": str(ip), "mac": "", "vendor": "", "sources": []})
    if MAC_RE.match(mac) and not entry["mac"]:
        entry["mac"] = mac
        entry["vendor"] = vendor(mac)
    if source not in entry["sources"]:
        entry["sources"].append(source)


def discover(net: dict, cancel: threading.Event, log) -> tuple[list[dict], dict]:
    """Appareils présents sur le sous-réseau, par trois méthodes complémentaires :
    ARP (arp-scan, deux passes), ping nmap ARP + ICMP, et la table des voisins du noyau.
    Un téléphone en veille peut ignorer une méthode et répondre à une autre."""
    rng = ipaddress.ip_network(net["scan_range"])
    iface = net["iface"]
    found: dict[str, dict] = {}
    stats = {"arp-scan": 0, "nmap": 0, "voisins": 0}
    if _privileged():
        for attempt in range(2):
            lines: list[str] = []
            _run_tracked(["arp-scan", f"--interface={iface}", "--plain", "--retry=3", "--timeout=800",
                          "--format=${ip}\t${mac}", str(rng)], cancel, lines.append, timeout=600)
            for line in lines:
                parts = line.strip().split("\t")
                if len(parts) == 2:
                    _add(found, rng, parts[0], parts[1], "arp-scan")
        stats["arp-scan"] = sum(1 for f in found.values() if "arp-scan" in f["sources"])
    with tempfile.TemporaryDirectory(prefix="radar-") as tmp:
        out = Path(tmp) / "ping.xml"
        argv = ["nmap", "-sn", "-n", "--max-retries", "3", "-oX", str(out)]
        if _privileged():
            argv += ["-e", iface, "-PR", "-PE", "-PP", "-PS22,80,443,445,3389,8080", "-PA80,443"]
        _run_tracked(argv + [str(rng)], cancel, timeout=900)
        for h in nmapxml.parse(out)[0]:
            _add(found, rng, h["ip"], h["mac"], "nmap")
    stats["nmap"] = sum(1 for f in found.values() if "nmap" in f["sources"])
    # Voisins déjà connus du système (appareils ayant échangé récemment avec ce poste)
    for n in _neigh(iface):
        _add(found, rng, n[0], n[1], "voisins")
    stats["voisins"] = sum(1 for f in found.values() if "voisins" in f["sources"])
    gw = net.get("gateway")
    if gw and gw not in found:
        _add(found, rng, gw, net.get("gateway_mac", ""), "passerelle")
    found.pop(net.get("address", ""), None)  # la machine d'audit n'est pas sa propre cible
    log(f"Découverte : {len(found)} appareil(s) — {stats}")
    return sorted(found.values(), key=lambda h: ipaddress.ip_address(h["ip"])), stats


def _neigh(iface: str) -> list[tuple[str, str]]:
    import json as _json
    from .netinfo import run as _run
    try:
        data = _json.loads(_run(["ip", "-j", "-4", "neigh", "show", "dev", iface]) or "[]")
    except ValueError:
        return []
    return [(n.get("dst", ""), n.get("lladdr", "")) for n in data
            if n.get("lladdr") and "FAILED" not in n.get("state", []) and "INCOMPLETE" not in n.get("state", [])]


def run_scan(net: dict, profile: str, cve_online: bool, cancel: threading.Event,
             progress, log, targets: list[str] | None = None) -> dict:
    """Audit complet ; progress(pourcentage, texte) et log(texte) sont appelés au fil de l'eau."""
    if profile not in PROFILES:
        raise ValueError("profil inconnu")
    prof = PROFILES[profile]
    started = _now()
    t0 = time.monotonic()

    progress(2, "Découverte des appareils…")
    disc_stats: dict = {}
    if targets is None:
        devices, disc_stats = discover(net, cancel, log)
    else:  # cibles explicites (tests) : adresses IPv4 validées une à une
        devices = [{"ip": str(ipaddress.IPv4Address(t)), "mac": "", "vendor": ""} for t in targets]
    log(f"{len(devices)} appareil(s) trouvé(s).")
    progress(10, f"{len(devices)} appareil(s) trouvé(s)")
    if cancel.is_set():
        raise Cancelled()

    hosts: list[dict] = []
    meta: dict = {}
    if devices:
        with tempfile.TemporaryDirectory(prefix="radar-") as tmp:
            tlist = Path(tmp) / "cibles.txt"
            tlist.write_text("\n".join(d["ip"] for d in devices) + "\n")
            xml = Path(tmp) / "scan.xml"
            argv = ["nmap", "-n", "-Pn", "-T4", "--max-retries", "2", "--host-timeout", "30m",
                    "--stats-every", "3s", "-oX", str(xml), "-iL", str(tlist)]
            if _privileged():
                argv += ["-sS"] + (["-sU"] if prof["udp"] else [])
                if prof["os"]:
                    argv += ["-O", "--osscan-limit"]
            else:
                argv += ["-sT"]
            ports = list(prof["ports"])
            if not _privileged() and prof["udp"]:
                ports = ["-p", "1-65535"]  # UDP impossible sans root
            argv += ports + prof["version"]
            if prof["scripts"]:
                scripts = SAFE_SCRIPTS + (["vulners"] if cve_online else [])
                argv += ["--script", ",".join(scripts), "--script-timeout", "90s"]
                if cve_online:
                    argv += ["--script-args", "mincvss=4.0"]

            phase = {"start": 10, "end": 12}
            tail: list[str] = []

            def on_line(line: str):
                if line.strip():
                    tail.append(line.rstrip()[:300])
                    del tail[:-40]
                for rx, a, b in PHASES:
                    if rx.search(line):
                        phase["start"], phase["end"] = a, b
                m = PCT_RE.search(line)
                if m:
                    pct = phase["start"] + (phase["end"] - phase["start"]) * float(m.group(1)) / 100
                    progress(min(97, int(pct)), "Analyse des ports et des services…"
                             if phase["start"] < 78 else "Contrôles de sécurité…")

            progress(12, "Analyse des ports et des services…")
            code = _run_tracked(argv, cancel, on_line)
            hosts, meta = nmapxml.parse(xml)
            meta["log"] = tail[-15:]
            if code != 0:
                errors = [t for t in tail if re.search(r"(?i)error|failed|requires|illegal|invalid|QUITTING", t)]
                raise RuntimeError("nmap : " + (errors[-1] if errors else f"code de sortie {code}"))

    # Fusion avec la découverte (adresse MAC et fabricant fiables via ARP)
    by_ip = {d["ip"]: d for d in devices}
    seen = set()
    for h in hosts:
        d = by_ip.get(h["ip"], {})
        h["mac"] = h["mac"] or d.get("mac", "")
        h["vendor"] = h["vendor"] or d.get("vendor", "") or vendor(h["mac"])
        seen.add(h["ip"])
    for d in devices:  # appareils sans port ouvert : présents mais silencieux
        if d["ip"] not in seen:
            hosts.append({"ip": d["ip"], "mac": d.get("mac", ""), "vendor": d.get("vendor", ""),
                          "hostname": "", "os": "", "os_accuracy": 0, "ports": [], "host_scripts": {}})
    hosts.sort(key=lambda h: ipaddress.ip_address(h["ip"]))

    progress(98, "Analyse des résultats…")
    summary = rules.analyse(hosts, net)
    progress(100, "Audit terminé")
    return {
        "format": 1,
        "started": started,
        "finished": _now(),
        "duration_s": int(time.monotonic() - t0),
        "profile": profile,
        "cve_online": cve_online,
        "mode": "complet (root)" if _privileged() else "limité (utilisateur)",
        "engine": meta,
        "discovery": disc_stats,
        "network": net,
        "hosts": hosts,
        "summary": summary,
    }

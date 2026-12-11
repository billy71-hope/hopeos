"""Lecture du rapport XML de nmap.

Le XML est produit localement par nmap, mais il contient des données venues des machines
scannées (bannières, sorties de scripts) : tout texte est nettoyé et borné.
"""

from __future__ import annotations

from xml.etree import ElementTree

from .netinfo import clean_text

SCRIPT_OUTPUT_LIMIT = 6000


def _script_output(el) -> str:
    text = el.get("output") or ""
    # Les retours à la ligne sont conservés, le reste des caractères de contrôle retiré.
    lines = ["".join(ch for ch in line if ch.isprintable()) for line in text.splitlines()]
    return "\n".join(lines)[:SCRIPT_OUTPUT_LIMIT]


def parse(path) -> tuple[list[dict], dict]:
    """Renvoie (hôtes, métadonnées du scan)."""
    try:
        tree = ElementTree.parse(path)
    except (ElementTree.ParseError, OSError):
        return [], {}
    root = tree.getroot()
    meta = {
        "nmap_version": clean_text(root.get("version"), 20),
        "args": clean_text(root.get("args"), 600),
    }
    hosts = []
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        host = {"ip": "", "mac": "", "vendor": "", "hostname": "", "os": "", "os_accuracy": 0,
                "ports": [], "host_scripts": {}}
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                host["ip"] = clean_text(a.get("addr"), 15)
            elif a.get("addrtype") == "mac":
                host["mac"] = clean_text(a.get("addr"), 17).lower()
                host["vendor"] = clean_text(a.get("vendor"), 80)
        hn = h.find("hostnames/hostname")
        if hn is not None:
            host["hostname"] = clean_text(hn.get("name"), 120)
        best = None
        for m in h.findall("os/osmatch"):
            acc = int(m.get("accuracy") or 0)
            if best is None or acc > best[1]:
                best = (clean_text(m.get("name"), 120), acc)
        if best:
            host["os"], host["os_accuracy"] = best
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") not in ("open", "open|filtered"):
                continue
            if state.get("state") == "open|filtered" and p.get("protocol") == "udp" and p.find("script") is None:
                continue  # UDP sans réponse : trop incertain pour être affiché
            svc = p.find("service")
            port = {
                "port": int(p.get("portid") or 0),
                "proto": clean_text(p.get("protocol"), 4),
                "state": clean_text(state.get("state"), 16),
                "service": clean_text(svc.get("name") if svc is not None else "", 40),
                "product": clean_text(svc.get("product") if svc is not None else "", 80),
                "version": clean_text(svc.get("version") if svc is not None else "", 40),
                "extrainfo": clean_text(svc.get("extrainfo") if svc is not None else "", 80),
                "tunnel": clean_text(svc.get("tunnel") if svc is not None else "", 8),
                "cpe": [clean_text(c.text, 120) for c in (svc.findall("cpe") if svc is not None else [])][:4],
                "scripts": {},
            }
            for s in p.findall("script"):
                sid = clean_text(s.get("id"), 60)
                if sid:
                    port["scripts"][sid] = _script_output(s)
            if not host["os"] and svc is not None and svc.get("ostype"):
                host["os"] = clean_text(svc.get("ostype"), 60)
            host["ports"].append(port)
        for s in h.findall("hostscript/script"):
            sid = clean_text(s.get("id"), 60)
            if sid:
                host["host_scripts"][sid] = _script_output(s)
        if host["ip"]:
            hosts.append(host)
    return hosts, meta

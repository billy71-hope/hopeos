"""Réseau actuellement connecté : interface, adresse, passerelle, DNS, Wi-Fi, fabricants."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import re
import socket
import subprocess
import time
from functools import lru_cache
from pathlib import Path

MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
MAX_SCAN_ADDRESSES = 4096  # au-delà, on se limite au /24 de la machine


C_ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C"}


def run(argv: list[str], timeout: float = 10) -> str:
    """Commande sans shell, en langue C (sorties stables quelle que soit la langue du système)."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env=C_ENV)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return r.stdout if r.returncode == 0 else ""


def clean_text(value, limit: int = 120) -> str:
    """Texte venu du réseau : caractères de contrôle retirés, longueur bornée."""
    text = "" if value is None else str(value)
    text = "".join(ch for ch in text if ch.isprintable())
    return text[:limit]


# ------------------------------------------------------------------ fabricants

@lru_cache(maxsize=1)
def _oui_table() -> dict[str, str]:
    table: dict[str, str] = {}
    nmap_db = Path("/usr/share/nmap/nmap-mac-prefixes")
    if nmap_db.exists():
        for line in nmap_db.read_text(encoding="utf-8", errors="replace").splitlines():
            if line and not line.startswith("#") and " " in line:
                prefix, name = line.split(" ", 1)
                if len(prefix) == 6:
                    table[prefix.upper()] = name.strip()
    ieee = Path("/usr/share/ieee-data/oui.csv")
    if ieee.exists():
        with ieee.open(encoding="utf-8", errors="replace", newline="") as f:
            for row in csv.reader(f):
                if len(row) >= 3 and len(row[1]) == 6:
                    table[row[1].upper()] = row[2].strip()
    return table


def vendor(mac: str | None) -> str:
    if not mac or not MAC_RE.match(mac.lower()):
        return ""
    first = int(mac[:2], 16)
    if first & 0x02:
        return "Adresse privée (aléatoire)"
    return clean_text(_oui_table().get(mac.replace(":", "")[:6].upper(), ""), 80)


# ------------------------------------------------------------------ réseau

def _json(argv: list[str]):
    out = run(argv)
    try:
        return json.loads(out) if out.strip() else []
    except json.JSONDecodeError:
        return []


def default_route() -> tuple[str, str] | None:
    """(passerelle, interface) de la route par défaut IPv4 la plus prioritaire."""
    routes = [r for r in _json(["ip", "-j", "-4", "route", "show", "default"])
              if r.get("gateway") and r.get("dev")]
    if not routes:
        return None
    best = min(routes, key=lambda r: r.get("metric", 0))
    return best["gateway"], best["dev"]


def iface_address(dev: str) -> ipaddress.IPv4Interface | None:
    for link in _json(["ip", "-j", "-4", "addr", "show", "dev", dev]):
        for a in link.get("addr_info", []):
            if a.get("family") == "inet" and a.get("local"):
                try:
                    return ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}")
                except ValueError:
                    continue
    return None


def iface_mac(dev: str) -> str:
    try:
        return Path(f"/sys/class/net/{dev}/address").read_text().strip().lower()
    except OSError:
        return ""


def neighbour_mac(ip: str, dev: str, tries: int = 3) -> str:
    for attempt in range(tries):
        for n in _json(["ip", "-j", "neigh", "show", ip, "dev", dev]):
            mac = (n.get("lladdr") or "").lower()
            if MAC_RE.match(mac):
                return mac
        if attempt < tries - 1:
            # Un datagramme vide vers le port « discard » suffit à déclencher une résolution ARP.
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(b"", (ip, 9))
            except OSError:
                pass
            time.sleep(0.4)
    return ""


def dns_servers(dev: str) -> list[str]:
    servers: list[str] = []
    out = run(["resolvectl", "dns", dev], timeout=4)
    if ":" in out:
        servers = out.split(":", 1)[1].split()
    if not servers:
        try:
            for line in Path("/etc/resolv.conf").read_text().splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1])
        except OSError:
            pass
    valid = []
    for s in servers:
        try:
            valid.append(str(ipaddress.ip_address(s.split("%")[0])))
        except ValueError:
            continue
    return valid[:6]


def _split_nmcli(line: str) -> list[str]:
    """Découpe une ligne nmcli -t -e yes (les « : » des valeurs sont échappés)."""
    fields, cur, esc = [], [], False
    for ch in line:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            fields.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    fields.append("".join(cur))
    return fields


def wifi_info(dev: str) -> dict:
    out = run(["nmcli", "-t", "-e", "yes", "-f", "ACTIVE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY",
               "device", "wifi", "list", "ifname", dev, "--rescan", "no"], timeout=6)
    for line in out.splitlines():
        f = _split_nmcli(line)
        if len(f) >= 7 and f[0] == "yes":
            return {
                "ssid": clean_text(f[1], 64),
                "bssid": clean_text(f[2].lower(), 17),
                "channel": clean_text(f[3], 8),
                "frequency": clean_text(f[4], 16),
                "signal": int(f[5]) if f[5].isdigit() else None,
                "security": clean_text(f[6], 40) or "Ouvert",
            }
    return {}


def connection_name(dev: str) -> str:
    out = run(["nmcli", "-t", "-e", "yes", "-g", "GENERAL.CONNECTION", "device", "show", dev], timeout=4)
    return clean_text(out.strip(), 64)


def scan_network(cidr: ipaddress.IPv4Interface) -> ipaddress.IPv4Network:
    """Plage à auditer : le sous-réseau, limité au /24 de la machine s'il est trop grand."""
    net = cidr.network
    if net.num_addresses > MAX_SCAN_ADDRESSES:
        net = ipaddress.ip_network(f"{cidr.ip}/24", strict=False)
    return net


def current() -> dict | None:
    """Description du réseau connecté, ou None hors connexion."""
    route = default_route()
    if not route:
        return None
    gateway, dev = route
    addr = iface_address(dev)
    if addr is None:
        return None
    gw_mac = neighbour_mac(gateway, dev)
    wifi = wifi_info(dev) if Path(f"/sys/class/net/{dev}/wireless").exists() else {}
    kind = "wifi" if wifi or Path(f"/sys/class/net/{dev}/wireless").exists() else "ethernet"
    target = scan_network(addr)
    ident = f"{gw_mac or gateway}|{wifi.get('ssid', 'filaire')}|{addr.network}"
    net_id = hashlib.sha256(ident.encode()).hexdigest()[:16]
    label = wifi.get("ssid") or connection_name(dev) or f"Réseau {addr.network}"
    return {
        "net_id": net_id,
        "label": label,
        "kind": kind,
        "iface": dev,
        "address": str(addr.ip),
        "cidr": str(addr.network),
        "scan_range": str(target),
        "own_mac": iface_mac(dev),
        "gateway": gateway,
        "gateway_mac": gw_mac,
        "gateway_vendor": vendor(gw_mac),
        "dns": dns_servers(dev),
        "wifi": wifi,
    }

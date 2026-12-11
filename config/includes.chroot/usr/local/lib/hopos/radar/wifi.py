"""Radar Wi-Fi : inventaire PASSIF des réseaux sans fil alentour et de leur sécurité.

Aucune attaque, aucune trame forgée : on lit les balises (beacons) que les points
d'accès diffusent publiquement, via NetworkManager (nouvelle recherche) puis
`iw … scan dump` (détails : WPS, PMF, suites d'authentification). Sans droits root.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import netinfo
from .rules import finding, score, sort_findings

BSS_RE = re.compile(r"^BSS ([0-9a-f:]{17})", re.I)


def wifi_ifaces() -> list[str]:
    out = netinfo.run(["iw", "dev"])
    return re.findall(r"Interface\s+(\S+)", out)


def _channel(freq: float) -> int:
    if 2412 <= freq <= 2472:
        return int((freq - 2407) / 5)
    if freq == 2484:
        return 14
    if 5000 <= freq <= 5900:
        return int((freq - 5000) / 5)
    if 5955 <= freq <= 7115:
        return int((freq - 5950) / 5)
    return 0


def _band(freq: float) -> str:
    return "2,4 GHz" if freq < 3000 else "5 GHz" if freq < 5925 else "6 GHz"


def parse_iw(text: str) -> list[dict]:
    """Analyse la sortie de `iw dev X scan dump`."""
    nets: list[dict] = []
    cur: dict | None = None
    section = ""
    for raw in text.splitlines():
        m = BSS_RE.match(raw)
        if m:
            cur = {"bssid": m.group(1).lower(), "ssid": "", "freq": 0.0, "signal": -100.0,
                   "privacy": False, "rsn": None, "wpa": None, "wps": False, "wps_locked": False,
                   "pmf": "aucune", "connected": "associated" in raw, "channel": 0, "width": "20 MHz"}
            nets.append(cur)
            section = ""
            continue
        if cur is None:
            continue
        line = raw.strip()
        if raw.startswith("\t") and not raw.startswith("\t\t") and not raw.startswith("\t *"):
            section = line.split(":", 1)[0]
        if line.startswith("freq:"):
            try:
                cur["freq"] = float(line.split()[1])
            except (IndexError, ValueError):
                pass
        elif line.startswith("signal:"):
            try:
                cur["signal"] = float(line.split()[1])
            except (IndexError, ValueError):
                pass
        elif line.startswith("SSID:"):
            cur["ssid"] = netinfo.clean_text(line[5:].strip(), 64)
        elif line.startswith("capability:"):
            cur["privacy"] = "Privacy" in line
        elif line.startswith("RSN:"):
            cur["rsn"] = {"auth": [], "pairwise": [], "group": ""}
            section = "RSN"
        elif line.startswith("WPA:"):
            cur["wpa"] = {"auth": [], "pairwise": [], "group": ""}
            section = "WPA"
        elif line.startswith("WPS:"):
            cur["wps"] = True
            section = "WPS"
        elif line.startswith("* STA channel width:") and "any" in line:
            cur["width"] = "40 MHz"
        elif line.startswith("* channel width:") and "80" in line:
            cur["width"] = "80 MHz"
        elif line.startswith("*") and section in ("RSN", "WPA"):
            target = cur["rsn" if section == "RSN" else "wpa"]
            body = line.lstrip("* ").strip()
            if body.startswith("Authentication suites:"):
                target["auth"] = body.split(":", 1)[1].split()
            elif body.startswith("Pairwise ciphers:"):
                target["pairwise"] = body.split(":", 1)[1].split()
            elif body.startswith("Group cipher:"):
                target["group"] = body.split(":", 1)[1].strip()
            elif body.startswith("Capabilities:") and section == "RSN":
                if "MFP-required" in body:
                    cur["pmf"] = "obligatoire"
                elif "MFP-capable" in body:
                    cur["pmf"] = "possible"
        elif section == "WPS" and "AP setup locked" in line:
            cur["wps_locked"] = "0x01" in line or "Yes" in line
    for n in nets:
        n["channel"] = _channel(n["freq"])
        n["band"] = _band(n["freq"])
    return nets


def security_label(n: dict) -> str:
    rsn, wpa = n.get("rsn"), n.get("wpa")
    if rsn:
        auth = set(rsn["auth"])
        if "SAE" in auth and ("PSK" in auth):
            base = "WPA2/WPA3"
        elif "SAE" in auth or "OWE" in auth:
            base = "WPA3"
        else:
            base = "WPA2"
        if "IEEE" in auth or "802.1X" in auth or any(a.startswith("IEEE") for a in auth):
            base += " Entreprise"
        elif "PSK" in auth or "SAE" in auth:
            base += " Personnel"
        return ("WPA/" + base) if wpa else base
    if wpa:
        return "WPA (ancien)"
    if n.get("privacy"):
        return "WEP"
    return "Ouvert"


def _level(n: dict) -> str:
    lab = n["security"]
    if lab == "Ouvert":
        return "haute"
    if lab == "WEP":
        return "critique"
    if lab.startswith("WPA (") or lab.startswith("WPA/"):
        return "moyenne"
    if n["wps"] and not n["wps_locked"]:
        return "moyenne"
    if lab.startswith("WPA3"):
        return "aucune"
    return "faible" if n["pmf"] == "aucune" else "aucune"


def analyse(nets: list[dict], own_ssid: str = "") -> dict:
    """Constats par réseau + constats globaux (jumeaux malveillants, encombrement)."""
    findings: list[dict] = []
    for n in nets:
        n["vendor"] = netinfo.vendor(n["bssid"])
        n["security"] = security_label(n)
        n["hidden"] = not n["ssid"] or set(n["ssid"]) <= {"\\", "x", "0"}
        n["findings"] = []
        name = n["ssid"] or "(réseau masqué)"
        where = f"{name} · {n['bssid']}"
        f = None
        if n["security"] == "Ouvert":
            f = finding("wifi-open", "haute", "Réseau Wi-Fi ouvert (sans chiffrement)",
                        "Tout le trafic peut être lu par n'importe qui à portée radio.",
                        "Activer WPA2-AES ou WPA3 ; pour un accès invité, utiliser OWE (Enhanced Open) "
                        "ou un portail avec isolation des clients.")
        elif n["security"] == "WEP":
            f = finding("wifi-wep", "critique", "Chiffrement WEP (cassable en quelques minutes)",
                        "WEP est obsolète depuis 2004 ; la clé se retrouve en capturant du trafic.",
                        "Remplacer par WPA2-AES ou WPA3 (changer de matériel si nécessaire).")
        elif n["security"].startswith("WPA (") or n["security"].startswith("WPA/"):
            f = finding("wifi-wpa1", "moyenne", "WPA1 / TKIP encore accepté",
                        "Le mode de compatibilité WPA/TKIP affaiblit tout le réseau.",
                        "Configurer le point d'accès en WPA2-AES (CCMP) seul, ou WPA3.")
        if f:
            n["findings"].append(f)
        if n["wps"] and not n["wps_locked"]:
            n["findings"].append(finding(
                "wifi-wps", "moyenne", "WPS activé",
                "Le WPS par code PIN est vulnérable aux attaques par force brute (Reaver, Pixie Dust) "
                "qui révèlent la clé Wi-Fi.", "Désactiver WPS dans l'interface du point d'accès."))
        if n["rsn"] and n["pmf"] == "aucune" and n["security"] not in ("Ouvert", "WEP"):
            n["findings"].append(finding(
                "wifi-pmf", "faible", "Trames de gestion non protégées (PMF/802.11w absent)",
                "Un attaquant peut déconnecter les appareils à distance (désauthentification) pour "
                "capturer la poignée de main WPA ou forcer une connexion vers un faux point d'accès.",
                "Activer la protection des trames de gestion (PMF « optionnel » ou « obligatoire »), "
                "incluse d'office avec WPA3."))
        for x in n["findings"]:
            x["port"] = where
        n["level"] = _level(n)
        findings += n["findings"]

    # Jumeaux malveillants : même nom, sécurité différente ou fabricants différents
    by_ssid: dict[str, list[dict]] = defaultdict(list)
    for n in nets:
        if not n["hidden"]:
            by_ssid[n["ssid"]].append(n)
    twins = []
    for ssid, group in by_ssid.items():
        secs = {g["security"] for g in group}
        vendors = {g["vendor"] for g in group if g["vendor"] and "aléatoire" not in g["vendor"]}
        if len(secs) > 1 and "Ouvert" in secs:
            sev = "critique" if ssid == own_ssid else "haute"
            twins.append(ssid)
            findings.append(finding(
                "wifi-evil-twin", sev, f"Jumeau malveillant possible : « {ssid} »",
                f"Le même nom de réseau est diffusé à la fois chiffré et OUVERT ({', '.join(sorted(secs))}). "
                "C'est la signature classique d'un faux point d'accès (evil twin) destiné à intercepter "
                "les connexions.", "Ne pas se connecter à la version ouverte ; localiser l'émetteur "
                "(puissance du signal) et le signaler à l'administrateur.",
                evidence="\n".join(f"{g['bssid']}  {g['security']}  {g['signal']:.0f} dBm  {g['vendor']}"
                                   for g in group)))
        elif len(vendors) > 1 and len(group) <= 4:
            findings.append(finding(
                "wifi-twin-vendor", "faible", f"Même nom, matériels différents : « {ssid} »",
                "Plusieurs points d'accès de fabricants différents diffusent ce nom. Cela peut être "
                "normal (réseau étendu) ou indiquer une imitation.",
                "Vérifier auprès de l'administrateur que chaque point d'accès est légitime.",
                evidence="\n".join(f"{g['bssid']}  {g['vendor']}" for g in group)))

    # Encombrement des canaux 2,4 GHz
    chans = Counter(n["channel"] for n in nets if n["band"] == "2,4 GHz")
    odd = [n for n in nets if n["band"] == "2,4 GHz" and n["channel"] not in (1, 6, 11)]
    if len(odd) >= 3:
        findings.append(finding(
            "wifi-overlap", "info", f"{len(odd)} réseaux sur des canaux 2,4 GHz qui se chevauchent",
            "Seuls les canaux 1, 6 et 11 ne se chevauchent pas ; les autres dégradent les performances.",
            "Pour vos points d'accès : choisir 1, 6 ou 11 en 2,4 GHz, et préférer la bande 5 GHz."))
    for n in nets:
        n["twin"] = n["ssid"] in twins
    findings = sort_findings(findings)
    summary = score(findings)
    summary.update({"networks": len(nets), "open": sum(n["security"] == "Ouvert" for n in nets),
                    "wps": sum(n["wps"] and not n["wps_locked"] for n in nets),
                    "channels": dict(chans)})
    return {"findings": findings, "summary": summary}


def scan(iface: str | None = None, rescan: bool = True) -> dict:
    ifaces = wifi_ifaces()
    if not ifaces:
        raise RuntimeError("Aucune carte Wi-Fi détectée.")
    iface = iface if iface in ifaces else ifaces[0]
    if rescan:
        netinfo.run(["nmcli", "device", "wifi", "rescan", "ifname", iface], timeout=15)
        import time
        time.sleep(3)
    nets = parse_iw(netinfo.run(["iw", "dev", iface, "scan", "dump"], timeout=15))
    own = next((n["ssid"] for n in nets if n["connected"]), "")
    result = analyse(nets, own)
    nets.sort(key=lambda n: -n["signal"])
    return {"format": "hopos-wifi/1", "iface": iface, "connected_ssid": own,
            "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "networks": nets, **result}

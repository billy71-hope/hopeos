"""Moteur d'analyse : vulnérabilités, mauvaises configurations, type d'appareil, score.

Chaque constat (« finding ») est rédigé en français avec une correction concrète,
pour être directement réutilisable dans un rapport d'audit.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

SEVERITIES = ["critique", "haute", "moyenne", "faible", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEVERITY_PENALTY = {"critique": 25, "haute": 12, "moyenne": 5, "faible": 1, "info": 0}

CVE_LINE = re.compile(r"(CVE-\d{4}-\d{4,7})\s+(\d{1,2}(?:\.\d)?)\s+(\S+)(\s+\*EXPLOIT\*)?")


def finding(fid: str, severity: str, title: str, detail: str, fix: str,
            port: dict | None = None, refs: list[str] | None = None, evidence: str = "") -> dict:
    return {
        "id": fid,
        "severity": severity,
        "title": title,
        "detail": detail,
        "fix": fix,
        "port": f"{port['port']}/{port['proto']}" if port else "",
        "service": port.get("service", "") if port else "",
        "refs": refs or [],
        "evidence": evidence[:1500],
    }


def _sev_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "critique"
    if score >= 7.0:
        return "haute"
    if score >= 4.0:
        return "moyenne"
    return "faible"


def _product(p: dict) -> str:
    return " ".join(x for x in (p.get("product"), p.get("version")) if x) or p.get("service") or "service"


# ------------------------------------------------------------------ règles par port

def port_findings(p: dict, is_gateway: bool) -> list[dict]:
    out: list[dict] = []
    port, svc, s = p["port"], p.get("service", ""), p.get("scripts", {})
    tls = p.get("tunnel") == "ssl" or svc in ("https", "ssl", "imaps", "pop3s", "smtps", "ldaps")

    if svc == "telnet" or port == 23:
        out.append(finding("telnet", "haute", "Telnet actif : identifiants transmis en clair",
                           "Le service Telnet ne chiffre rien : mots de passe et commandes sont lisibles "
                           "par toute personne présente sur le réseau.",
                           "Désactiver Telnet et administrer l'équipement en SSH.", p, ["CWE-319"]))

    if svc == "ftp" or port == 21:
        anon = s.get("ftp-anon", "")
        if "Anonymous FTP login allowed" in anon:
            out.append(finding("ftp-anon", "haute", "FTP anonyme autorisé",
                               "N'importe qui peut se connecter au serveur FTP sans mot de passe.",
                               "Désactiver l'accès anonyme ou le limiter à un dossier public en lecture seule.",
                               p, ["CWE-284"], anon))
        elif not tls:
            out.append(finding("ftp-clear", "moyenne", "FTP non chiffré",
                               "Les identifiants et les fichiers transitent en clair.",
                               "Remplacer FTP par SFTP ou FTPS.", p, ["CWE-319"]))

    if svc in ("http", "http-proxy", "http-alt") and not tls and is_gateway:
        out.append(finding("admin-http", "moyenne", "Interface d'administration en HTTP",
                           "La page d'administration de la passerelle n'est pas chiffrée : le mot de passe "
                           "administrateur peut être intercepté.",
                           "Activer HTTPS sur l'interface d'administration et désactiver l'accès HTTP.",
                           p, ["CWE-319"]))

    if svc in ("microsoft-ds", "netbios-ssn") or port in (139, 445):
        proto = s.get("smb-protocols", "")
        if "NT LM 0.12" in proto or "SMBv1" in proto:
            out.append(finding("smbv1", "haute", "SMBv1 activé",
                               "SMBv1 est obsolète et exploité par des rançongiciels (WannaCry, NotPetya).",
                               "Désactiver SMBv1 (Windows : Set-SmbServerConfiguration -EnableSMB1Protocol $false).",
                               p, ["MS17-010"], proto))
        sec = s.get("smb2-security-mode", "") + s.get("smb-security-mode", "")
        if "not required" in sec or "disabled" in sec.lower():
            out.append(finding("smb-signing", "moyenne", "Signature SMB non exigée",
                               "Sans signature obligatoire, un attaquant du réseau peut relayer des "
                               "authentifications NTLM (attaque par relais).",
                               "Exiger la signature SMB (GPO « Microsoft network server: Digitally sign "
                               "communications (always) »).", p, ["CWE-294"], sec))
        if "VULNERABLE" in s.get("smb-vuln-ms17-010", ""):
            out.append(finding("ms17-010", "critique", "Vulnérable à EternalBlue (MS17-010)",
                               "Exécution de code à distance sans authentification sur le service SMB.",
                               "Appliquer immédiatement le correctif MS17-010 et désactiver SMBv1.",
                               p, ["CVE-2017-0144", "MS17-010"], s["smb-vuln-ms17-010"]))

    ssl_checks = {
        "ssl-heartbleed": ("critique", "Heartbleed (OpenSSL)", "Fuite de la mémoire du serveur : clés privées, "
                           "sessions et mots de passe peuvent être lus à distance.",
                           "Mettre à jour OpenSSL, puis régénérer les clés et certificats.", "CVE-2014-0160"),
        "ssl-ccs-injection": ("haute", "Injection CCS (OpenSSL)", "Permet une interception des sessions TLS.",
                              "Mettre à jour OpenSSL.", "CVE-2014-0224"),
        "ssl-poodle": ("moyenne", "POODLE (SSLv3)", "SSLv3 est accepté et peut être déchiffré.",
                       "Désactiver SSLv3 ; n'autoriser que TLS 1.2 et 1.3.", "CVE-2014-3566"),
        "ssl-dh-params": ("moyenne", "Paramètres Diffie-Hellman faibles", "Échange de clés vulnérable "
                          "(Logjam ou groupe trop petit).", "Utiliser des groupes DH ≥ 2048 bits ou ECDHE.",
                          "CVE-2015-4000"),
    }
    for sid, (sev, title, detail, fix, ref) in ssl_checks.items():
        if "VULNERABLE" in s.get(sid, ""):
            out.append(finding(sid, sev, title, detail, fix, p, [ref], s[sid]))
    if "SSLv2 supported" in s.get("sslv2", ""):
        out.append(finding("sslv2", "haute", "SSLv2 accepté", "Protocole cassé depuis 1996.",
                           "Désactiver SSLv2 et SSLv3.", p, ["CVE-2016-0800"], s["sslv2"]))

    cert = s.get("ssl-cert", "")
    if cert:
        m = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", cert)
        if m:
            try:
                end = datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
                if end < datetime.now(timezone.utc):
                    out.append(finding("cert-expired", "moyenne", "Certificat TLS expiré",
                                       f"Le certificat a expiré le {m.group(1)} : les utilisateurs s'habituent "
                                       "à ignorer les alertes, ce qui facilite l'interception.",
                                       "Renouveler le certificat (Let's Encrypt ou autorité interne).", p, [], cert))
            except ValueError:
                pass
        subj = re.search(r"Subject:\s*(.+)", cert)
        iss = re.search(r"Issuer:\s*(.+)", cert)
        if subj and iss and subj.group(1).strip() == iss.group(1).strip():
            out.append(finding("cert-selfsigned", "faible", "Certificat TLS auto-signé",
                               "Le certificat n'est pas émis par une autorité reconnue.",
                               "Utiliser un certificat d'une autorité publique ou d'une PKI interne.", p, [], cert))

    if svc == "ms-wbt-server" or port == 3389:
        rdp = s.get("rdp-enum-encryption", "")
        if rdp and "CredSSP (NLA): SUCCESS" not in rdp:
            out.append(finding("rdp-nla", "haute", "Bureau à distance sans NLA",
                               "Sans authentification au niveau du réseau, l'écran de connexion est exposé "
                               "avant toute authentification (force brute, failles pré-authentification).",
                               "Activer l'authentification NLA et restreindre RDP à un VPN.", p,
                               ["CVE-2019-0708"], rdp))
        else:
            out.append(finding("rdp-exposed", "moyenne", "Bureau à distance (RDP) accessible",
                               "RDP est une cible privilégiée de force brute et de rançongiciels.",
                               "Limiter RDP aux postes d'administration ou le placer derrière un VPN.", p))

    if svc == "vnc" or 5900 <= port <= 5910:
        vnc = s.get("vnc-info", "")
        if re.search(r"None|No authentication", vnc):
            out.append(finding("vnc-noauth", "critique", "VNC sans mot de passe",
                               "Prise de contrôle complète de l'écran sans authentification.",
                               "Exiger un mot de passe fort et restreindre VNC à un tunnel SSH ou VPN.", p, [], vnc))
        else:
            out.append(finding("vnc-exposed", "moyenne", "VNC accessible sur le réseau",
                               "VNC chiffre mal les sessions et subit la force brute.",
                               "Passer VNC par un tunnel SSH ou un VPN.", p, [], vnc))

    if svc == "redis" or port == 6379:
        info = s.get("redis-info", "")
        if "Version" in info or "redis_version" in info:
            out.append(finding("redis-noauth", "critique", "Redis sans authentification",
                               "Lecture et écriture de toutes les données, souvent exécution de commandes.",
                               "Activer requirepass / ACL et lier Redis à 127.0.0.1.", p, ["CWE-306"], info))
    if svc == "mongodb" or port == 27017:
        info = s.get("mongodb-info", "")
        if info and "auth" not in info.lower():
            out.append(finding("mongo-noauth", "critique", "MongoDB sans authentification",
                               "Base de données lisible par n'importe qui sur le réseau.",
                               "Activer l'authentification (security.authorization: enabled).", p, ["CWE-306"], info))
    if svc in ("mysql", "postgresql", "ms-sql-s", "oracle-tns") or port in (3306, 5432, 1433, 1521):
        out.append(finding("db-exposed", "moyenne", f"Base de données exposée ({_product(p)})",
                           "Le serveur de base de données accepte les connexions réseau.",
                           "Restreindre l'écoute aux serveurs applicatifs (pare-feu, bind-address).", p))

    if svc == "snmp" and s.get("snmp-info"):
        out.append(finding("snmp-public", "haute", "SNMP répond avec la communauté par défaut",
                           "La communauté « public » donne accès à la configuration de l'équipement.",
                           "Désactiver SNMP v1/v2c ou utiliser SNMPv3 avec authentification.", p,
                           ["CVE-1999-0517"], s["snmp-info"]))
    if svc == "upnp" or s.get("upnp-info"):
        out.append(finding("upnp", "moyenne", "UPnP exposé",
                           "UPnP permet d'ouvrir des ports sur la passerelle sans authentification.",
                           "Désactiver UPnP sur la passerelle.", p, [], s.get("upnp-info", "")))
    if "Recursion appears to be enabled" in s.get("dns-recursion", "") and not is_gateway:
        out.append(finding("dns-recursion", "faible", "Serveur DNS récursif ouvert",
                           "Peut servir à des attaques par amplification.",
                           "Limiter la récursion aux clients internes.", p, [], s["dns-recursion"]))

    if "Server supports SSHv1" in s.get("sshv1", ""):
        out.append(finding("sshv1", "haute", "SSH version 1 acceptée", "Protocole cassé.",
                           "Désactiver SSHv1 (Protocol 2).", p, [], s["sshv1"]))
    algos = s.get("ssh2-enum-algos", "")
    weak = sorted({w for w in ("diffie-hellman-group1-sha1", "arcfour", "3des-cbc", "aes128-cbc",
                               "hmac-md5", "ssh-dss") if w in algos})
    if weak:
        out.append(finding("ssh-weak", "faible", "Algorithmes SSH faibles",
                           "Algorithmes obsolètes acceptés : " + ", ".join(weak) + ".",
                           "Retirer ces algorithmes de la configuration du serveur SSH.", p, [], algos))

    methods = s.get("http-methods", "")
    risky = re.search(r"Potentially risky methods:\s*(.+)", methods)
    if risky:
        out.append(finding("http-methods", "moyenne" if re.search(r"PUT|DELETE", risky.group(1)) else "faible",
                           "Méthodes HTTP risquées", f"Méthodes acceptées : {risky.group(1).strip()}.",
                           "N'autoriser que GET, POST et HEAD.", p, ["CWE-650"], methods))

    # CVE connues pour la version détectée (script vulners, si activé)
    vul = s.get("vulners", "")
    if vul:
        seen = set()
        cves = []
        for m in CVE_LINE.finditer(vul):
            cve, score, url, exploit = m.group(1), float(m.group(2)), m.group(3), bool(m.group(4))
            if cve not in seen:
                seen.add(cve)
                cves.append((score, cve, url, exploit))
        cves.sort(reverse=True)
        for score, cve, url, exploit in cves[:12]:
            if score < 4.0:
                continue
            sev = _sev_from_cvss(score)
            out.append(finding(f"cve:{cve}", sev, f"{cve} — {_product(p)} (CVSS {score})",
                               ("Un exploit public existe. " if exploit else "")
                               + f"La version détectée de {_product(p)} est concernée par cette vulnérabilité.",
                               "Mettre à jour le logiciel vers une version corrigée ; à défaut, restreindre "
                               "l'accès au service.", p, [cve, url]))
    return out


# ------------------------------------------------------------------ règles réseau

def network_findings(net: dict) -> list[dict]:
    out = []
    wifi = net.get("wifi") or {}
    sec = (wifi.get("security") or "").upper()
    if wifi:
        if sec in ("", "--", "OUVERT"):
            out.append(finding("wifi-open", "haute", "Réseau Wi-Fi ouvert",
                               "Aucun chiffrement : tout le trafic non chiffré est lisible par les voisins.",
                               "Activer WPA2-AES ou WPA3 avec une phrase secrète forte.", None, ["CWE-311"]))
        elif "WEP" in sec:
            out.append(finding("wifi-wep", "critique", "Chiffrement Wi-Fi WEP",
                               "WEP se casse en quelques minutes.", "Passer en WPA2-AES ou WPA3.", None))
        elif "WPA1" in sec and "WPA2" not in sec:
            out.append(finding("wifi-wpa1", "haute", "Chiffrement Wi-Fi WPA (version 1)",
                               "WPA/TKIP est obsolète.", "Passer en WPA2-AES ou WPA3.", None))
        elif "WPA3" not in sec:
            out.append(finding("wifi-wpa2", "info", "Wi-Fi en WPA2",
                               "Niveau correct ; la robustesse dépend de la phrase secrète.",
                               "Préférer WPA3 si tous les appareils le permettent.", None))
    return out


# ------------------------------------------------------------------ classification

PHONE_VENDORS = ("apple", "samsung", "xiaomi", "huawei", "oppo", "vivo", "tecno", "infinix", "itel",
                 "transsion", "realme", "oneplus", "motorola", "nokia", "honor", "google")
TV_VENDORS = ("lg electronics", "sony", "tcl", "hisense", "roku", "vizio")
IOT_VENDORS = ("espressif", "tuya", "shenzhen", "sonoff", "amazon", "ring")
CAMERA_VENDORS = ("hikvision", "dahua", "axis", "uniview", "ezviz", "reolink")
NETWORK_VENDORS = ("tp-link", "huawei technologies", "zte", "mikrotik", "ubiquiti", "cisco", "netgear",
                   "d-link", "tenda", "aruba", "fortinet", "juniper", "sagemcom", "zyxel")


def classify(host: dict) -> str:
    ports = {p["port"] for p in host.get("ports", [])}
    vendor = (host.get("vendor") or "").lower()
    os_name = (host.get("os") or "").lower()
    if host.get("is_gateway"):
        return "routeur"
    if ports & {9100, 631, 515} or "printer" in os_name:
        return "imprimante"
    if ports & {554, 8554, 37777} or any(v in vendor for v in CAMERA_VENDORS):
        return "camera"
    if ports & {5000, 5001} and ("synology" in vendor or "qnap" in vendor):
        return "nas"
    if any(v in vendor for v in NETWORK_VENDORS) and ports & {22, 23, 80, 443, 161}:
        return "reseau"
    if "windows" in os_name or ports & {135, 3389} or (445 in ports and "linux" not in os_name):
        return "pc_windows"
    if "mac os" in os_name or "macos" in os_name or ("apple" in vendor and 62078 not in ports
                                                     and ports & {22, 548, 5900}):
        return "mac"
    if any(v in vendor for v in TV_VENDORS) or ports & {8008, 8009, 7000}:
        return "tv"
    if any(v in vendor for v in IOT_VENDORS):
        return "iot"
    if 62078 in ports or "android" in os_name or "ios" in os_name or any(v in vendor for v in PHONE_VENDORS):
        return "telephone"
    if ("linux" in os_name or ports & {22}) and ports & {80, 443, 8080, 3306, 5432, 25, 53}:
        return "serveur"
    if "linux" in os_name or 22 in ports:
        return "pc_linux"
    return "inconnu"


TYPE_LABELS = {
    "routeur": "Passerelle / routeur", "reseau": "Équipement réseau", "pc_windows": "Ordinateur Windows",
    "pc_linux": "Ordinateur Linux", "mac": "Ordinateur Mac", "telephone": "Téléphone / tablette",
    "imprimante": "Imprimante", "camera": "Caméra IP", "serveur": "Serveur", "nas": "Stockage réseau (NAS)",
    "tv": "Téléviseur / multimédia", "iot": "Objet connecté", "inconnu": "Appareil inconnu",
}


# ------------------------------------------------------------------ synthèse

def analyse(hosts: list[dict], net: dict) -> dict:
    """Complète chaque hôte (type, constats) et calcule la synthèse du réseau."""
    counts = {s: 0 for s in SEVERITIES}
    for h in hosts:
        h["is_gateway"] = h["ip"] == net.get("gateway")
        h["is_self"] = h["ip"] == net.get("address")
        h["type"] = classify(h)
        h["type_label"] = TYPE_LABELS[h["type"]]
        found = []
        for p in h["ports"]:
            found.extend(port_findings(p, h["is_gateway"]))
        if "smb-vuln-ms17-010" in h.get("host_scripts", {}) and "VULNERABLE" in h["host_scripts"]["smb-vuln-ms17-010"]:
            found.append(finding("ms17-010", "critique", "Vulnérable à EternalBlue (MS17-010)",
                                 "Exécution de code à distance sans authentification.",
                                 "Appliquer le correctif MS17-010 et désactiver SMBv1.", None,
                                 ["CVE-2017-0144"], h["host_scripts"]["smb-vuln-ms17-010"]))
        found.sort(key=lambda f: SEVERITY_RANK[f["severity"]])
        h["findings"] = found
        h["worst"] = found[0]["severity"] if found else "aucune"
        for f in found:
            counts[f["severity"]] += 1
    net_found = network_findings(net)
    if not [h for h in hosts if not h.get("is_gateway")]:
        net_found.append(finding(
            "client-isolation", "info", "Aucun autre appareil visible sur ce réseau",
            "Seule la passerelle répond. Soit aucun autre appareil n'est connecté, soit le point d'accès "
            "isole ses clients (partage de connexion d'un téléphone, Wi-Fi invité ou public) : les appareils "
            "ne peuvent alors pas se voir entre eux, et aucun outil ne peut les découvrir depuis ce poste.",
            "Pour auditer les autres appareils, connectez ce poste à un réseau sans isolation (réseau interne, "
            "port Ethernet) ou désactivez l'isolation des clients sur le point d'accès si vous l'administrez.",
            None))
    for f in net_found:
        counts[f["severity"]] += 1
    penalty = sum(SEVERITY_PENALTY[s] * n for s, n in counts.items())
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "E"
    open_ports = sum(len(h["ports"]) for h in hosts)
    return {"counts": counts, "score": score, "grade": grade, "network_findings": net_found,
            "open_ports": open_ports, "host_count": len(hosts)}


def score(findings: list[dict]) -> dict:
    """Score 0–100 et note A–E d'une liste de constats (mêmes pondérations que l'audit réseau)."""
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    value = max(0, 100 - sum(SEVERITY_PENALTY[s] * n for s, n in counts.items()))
    grade = "A" if value >= 90 else "B" if value >= 75 else "C" if value >= 55 else "D" if value >= 35 else "E"
    return {"counts": counts, "score": value, "grade": grade}


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: SEVERITY_RANK.get(f["severity"], 9))

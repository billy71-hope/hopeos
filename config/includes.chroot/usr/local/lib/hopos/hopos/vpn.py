"""hopos vpn — VPN OpenVPN et WireGuard (NetworkManager) : import, connexion, coupe-circuit automatique.

Les connexions importées appartiennent à l'utilisateur (connection.permissions) : il peut ensuite
les connecter, déconnecter et supprimer sans mot de passe. Seul l'import demande les droits root.
Les mots de passe éventuels restent gérés par NetworkManager (demandés à la connexion), jamais par hopOS.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

from .common import HoposError, journal, need_root, real_user, run, which

AUTO_FLAG = Path("/etc/hopos/vpn-killswitch-auto")
VPN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
MAX_CONF = 64 * 1024
TYPES = ("wireguard", "openvpn")
# Directives OpenVPN qui exécutent un programme : refusées à l'import (fichier piégé)
OVPN_EXEC = re.compile(r"^\s*(up|down|route-up|route-pre-down|ipchange|tls-verify|auth-user-pass-verify|"
                       r"client-connect|client-disconnect|learn-address|script-security|plugin)\b", re.M)


def _nmcli(args: list[str], timeout: int = 30):
    if not which("nmcli"):
        raise HoposError("NetworkManager (nmcli) est absent.")
    return run(["nmcli", *args], timeout=timeout)


def _guess_type(text: str) -> str:
    if re.search(r"^\s*\[Interface\]", text, re.M) and re.search(r"^\s*PrivateKey\s*=", text, re.M):
        return "wireguard"
    if re.search(r"^\s*(client|remote\s+\S+)", text, re.M):
        return "openvpn"
    raise HoposError("Format non reconnu : fichier WireGuard (.conf) ou OpenVPN (.ovpn) attendu.")


def connections() -> list[dict]:
    """VPN connus de NetworkManager (OpenVPN, WireGuard), avec leur état."""
    res = _nmcli(["-t", "-f", "NAME,UUID,TYPE,DEVICE,ACTIVE", "connection", "show"])
    rows = []
    for line in res.stdout.splitlines():
        # nmcli -t échappe les « : » des noms par « \: »
        parts = re.split(r"(?<!\\):", line)
        if len(parts) < 5:
            continue
        name, uuid, ctype, dev, active = (p.replace("\\:", ":") for p in parts[:5])
        if ctype == "vpn":
            data = _nmcli(["-g", "vpn.service-type", "connection", "show", uuid], 10).stdout
            if "openvpn" not in data:
                continue
            kind = "openvpn"
        elif ctype == "wireguard":
            kind = "wireguard"
        else:
            continue
        row = {"nom": name, "uuid": uuid, "type": kind, "actif": active in ("yes", "oui"),
               "interface": dev or "", "adresse": "", "serveur": ""}
        rows.append(row)
    for row in rows:
        if row["actif"]:
            addr = _nmcli(["-g", "IP4.ADDRESS", "connection", "show", row["uuid"]], 10).stdout.strip()
            row["adresse"] = addr.split("|")[0].strip()
        if row["type"] == "openvpn":
            data = _nmcli(["-g", "vpn.data", "connection", "show", row["uuid"]], 10).stdout
            m = re.search(r"remote\s*=\s*([^,\s]+)", data)
            row["serveur"] = m.group(1) if m else ""
    return rows


def _find(name: str) -> dict:
    for c in connections():
        if name in (c["nom"], c["uuid"]):
            return c
    raise HoposError(f"VPN inconnu : {name}")


def vpn_list(as_json: bool) -> int:
    rows = connections()
    if as_json:
        print(json.dumps({"vpn": rows, "auto": AUTO_FLAG.exists()}, ensure_ascii=False, indent=2))
        return 0
    if not rows:
        print("Aucun VPN. Importez un fichier : sudo hopos vpn import fichier.conf --name nom")
    for c in rows:
        print(f"{'●' if c['actif'] else '○'} {c['nom']:<24} {c['type']:<10} {c['adresse'] or ''}")
    print(f"Coupe-circuit automatique : {'ACTIF' if AUTO_FLAG.exists() else 'inactif'}")
    return 0


def vpn_import(source: str, name: str, kind: str | None) -> int:
    """Importe un fichier (ou « - » : entrée standard) comme VPN appartenant à l'utilisateur réel."""
    need_root("hopos vpn import")
    if not VPN_NAME_RE.fullmatch(name or ""):
        raise HoposError("Nom invalide : lettres, chiffres, « - » et « _ » (32 max).")
    if source == "-":
        text = sys.stdin.read(MAX_CONF + 1)
    else:
        p = Path(source)
        if not p.is_file() or p.stat().st_size > MAX_CONF:
            raise HoposError("Fichier introuvable ou trop gros (64 Ko max).")
        text = p.read_text(encoding="utf-8", errors="replace")
    if len(text) > MAX_CONF or "\x00" in text:
        raise HoposError("Fichier invalide ou trop gros (64 Ko max).")
    kind = kind or _guess_type(text)
    if kind not in TYPES:
        raise HoposError("Type : wireguard ou openvpn.")
    if any(c["nom"] == name for c in connections()):
        raise HoposError(f"Un VPN « {name} » existe déjà : choisissez un autre nom ou supprimez-le.")
    if kind == "openvpn" and OVPN_EXEC.search(text):
        # Ces directives exécutent des programmes : refusées (un fichier piégé ne doit rien lancer)
        raise HoposError("Fichier OpenVPN refusé : il contient des directives qui exécutent des programmes "
                        "(up, down, route-up, script-security, plugin…). Retirez-les.")
    user = real_user().pw_name
    tmp = Path(tempfile.mkdtemp(prefix="hopos-vpn-"))
    try:
        os.chmod(tmp, 0o700)
        # WireGuard : le nom du fichier devient celui de l'interface (15 car. max) ; préfixe « wg »
        # pour que le coupe-circuit (oifname "wg*") laisse passer le tunnel.
        stem = ("wg" + re.sub(r"[^a-z0-9]", "", name.lower()))[:15] if kind == "wireguard" else "hopos-vpn"
        if kind == "wireguard" and any(c["interface"] == stem or c["nom"] == stem for c in connections()):
            stem = (stem[:12] + os.urandom(2).hex())[:15]
        conf = tmp / (stem + (".conf" if kind == "wireguard" else ".ovpn"))
        fd = os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        res = _nmcli(["connection", "import", "type", kind, "file", str(conf)], 60)
        if res.returncode != 0:
            raise HoposError("Import refusé par NetworkManager : " + (res.stderr.strip() or res.stdout.strip())[:300])
        m = re.search(r"\(([0-9a-f-]{36})\)", res.stdout)
        if not m:
            raise HoposError("Import effectué, mais connexion introuvable : vérifiez avec « nmcli connection ».")
        uuid = m.group(1)
        mod = ["connection", "modify", uuid, "connection.id", name, "connection.permissions", f"user:{user}",
               "connection.autoconnect", "no"]
        if kind == "openvpn":
            # Secrets gardés par l'agent de l'utilisateur (trousseau), demandés à la connexion
            mod += ["+vpn.data", "password-flags=1"]
        res = _nmcli(mod, 30)
        if res.returncode != 0:
            _nmcli(["connection", "delete", uuid], 30)
            raise HoposError("Configuration refusée : " + res.stderr.strip()[:300])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    journal("vpn-import", f"{name} ({kind}) pour {user}")
    print(f"VPN « {name} » importé ({kind}). Connexion : hopos vpn up {name}")
    return 0


def vpn_up(name: str) -> int:
    c = _find(name)
    res = _nmcli(["connection", "up", "uuid", c["uuid"]], 90)
    if res.returncode != 0:
        raise HoposError("Connexion impossible : " + (res.stderr.strip() or res.stdout.strip())[:300])
    journal("vpn-up", c["nom"])
    print(f"VPN « {c['nom']} » connecté."
          + (" Coupe-circuit automatique activé." if AUTO_FLAG.exists() else ""))
    return 0


def vpn_down(name: str) -> int:
    c = _find(name)
    res = _nmcli(["connection", "down", "uuid", c["uuid"]], 60)
    if res.returncode != 0:
        raise HoposError("Déconnexion impossible : " + res.stderr.strip()[:300])
    journal("vpn-down", c["nom"])
    print(f"VPN « {c['nom']} » déconnecté."
          + (" Le coupe-circuit reste actif : désactivez-le dans Bouclier pour revenir en accès direct."
             if AUTO_FLAG.exists() else ""))
    return 0


def vpn_delete(name: str) -> int:
    c = _find(name)
    res = _nmcli(["connection", "delete", "uuid", c["uuid"]], 60)
    if res.returncode != 0:
        raise HoposError("Suppression impossible : " + res.stderr.strip()[:300])
    journal("vpn-delete", c["nom"])
    print(f"VPN « {c['nom']} » supprimé.")
    return 0


def vpn_auto(state: str) -> int:
    need_root("hopos vpn auto")
    if state == "on":
        AUTO_FLAG.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        AUTO_FLAG.write_text("1\n")
        print("Coupe-circuit automatique ACTIF : il s'enclenche dès qu'un VPN se connecte.")
    else:
        AUTO_FLAG.unlink(missing_ok=True)
        print("Coupe-circuit automatique désactivé.")
    journal("vpn-auto", state)
    return 0


def dispatch(action: str, name: str | None, source: str | None, kind: str | None, as_json: bool) -> int:
    if action in ("list", "status"):
        return vpn_list(as_json)
    if action == "auto":
        if name not in ("on", "off"):
            raise HoposError("hopos vpn auto on|off")
        return vpn_auto(name)
    if action == "import":
        if not source:
            raise HoposError("hopos vpn import <fichier|-> --name <nom>")
        return vpn_import(source, name or Path(source).stem, kind)
    if not name:
        raise HoposError("Nom du VPN requis (voir « hopos vpn list »).")
    return {"up": vpn_up, "down": vpn_down, "delete": vpn_delete}[action](name)


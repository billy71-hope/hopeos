#!/usr/bin/env python3
"""Génère la liste figée des outils hopOS absents de Debian (manifeste.json).

Usage : python3 -I packaging/outils-manifeste.py

Pour chaque outil : la dernière version publiée par son auteur, l'adresse officielle et
l'empreinte SHA-256 publiée par GitHub (ou calculée ici une fois, si l'auteur n'en publie pas).
Le manifeste est livré dans le paquet signé hopos-outils : `hopos-outils installer` n'installe
que ces versions, et refuse tout fichier dont l'empreinte diffère.

Nécessite : gh (authentifié), curl.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
SORTIE = RACINE / "config/includes.chroot/usr/share/hopos/outils/manifeste.json"
UA = {"User-Agent": "hopos-outils-manifeste"}

# ---------------------------------------------------------------------------------------------
# Catalogue : id, nom affiché, catégorie (dossier GNOME), description, méthode d'installation.
# Catégories : reco, web, vuln, exploit, mdp, interne, sansfil, trafic, forensique, services
# ---------------------------------------------------------------------------------------------
GH = "github"
CATALOGUE: list[dict] = [
    # --- Reconnaissance -----------------------------------------------------------------------
    {"id": "nuclei", "nom": "Nuclei", "cat": "vuln", "desc": "Scanner de vulnérabilités à modèles",
     "type": GH, "repo": "projectdiscovery/nuclei", "asset": r"nuclei_.*_linux_amd64\.zip$",
     "archive": "zip", "binaires": {"nuclei": "nuclei"}},
    {"id": "httpx", "nom": "httpx (ProjectDiscovery)", "cat": "reco", "desc": "Sondage HTTP massif",
     "type": GH, "repo": "projectdiscovery/httpx", "asset": r"httpx_.*_linux_amd64\.zip$",
     "archive": "zip", "binaires": {"httpx": "httpx-toolkit"}},
    {"id": "subfinder", "nom": "Subfinder", "cat": "reco", "desc": "Découverte passive de sous-domaines",
     "type": GH, "repo": "projectdiscovery/subfinder", "asset": r"subfinder_.*_linux_amd64\.zip$",
     "archive": "zip", "binaires": {"subfinder": "subfinder"}},
    {"id": "katana", "nom": "Katana", "cat": "web", "desc": "Exploration de sites web",
     "type": GH, "repo": "projectdiscovery/katana", "asset": r"katana_.*_linux_amd64\.zip$",
     "archive": "zip", "binaires": {"katana": "katana"}},
    {"id": "naabu", "nom": "Naabu", "cat": "reco", "desc": "Scanner de ports rapide",
     "type": GH, "repo": "projectdiscovery/naabu", "asset": r"naabu_.*_linux_amd64\.zip$",
     "archive": "zip", "binaires": {"naabu": "naabu"}},
    {"id": "dnsx", "nom": "dnsx", "cat": "reco", "desc": "Résolution DNS massive",
     "type": GH, "repo": "projectdiscovery/dnsx", "asset": r"dnsx_.*_linux_amd64\.zip$",
     "archive": "zip", "binaires": {"dnsx": "dnsx"}},
    {"id": "amass", "nom": "Amass", "cat": "reco", "desc": "Cartographie de la surface d'attaque",
     "type": GH, "repo": "owasp-amass/amass", "asset": r"amass_linux_amd64\.tar\.gz$",
     "archive": "tar.gz", "binaires": {"amass": "amass"}},
    {"id": "theharvester", "nom": "theHarvester", "cat": "reco", "desc": "E-mails, noms et sous-domaines (OSINT)",
     "type": "pipx-git", "repo": "laramies/theHarvester", "commande": "theHarvester"},
    {"id": "gowitness", "nom": "gowitness", "cat": "web", "desc": "Captures d'écran de sites web",
     "type": GH, "repo": "sensepost/gowitness", "asset": r"gowitness-.*-linux-amd64$",
     "archive": "brut", "binaires": {"*": "gowitness"}},
    # --- Web ----------------------------------------------------------------------------------
    {"id": "burpsuite", "nom": "Burp Suite", "cat": "web", "desc": "Proxy d'interception et tests web",
     "type": "burp"},
    {"id": "zaproxy", "nom": "ZAP", "cat": "web", "desc": "Proxy d'interception et scanner web (OWASP)",
     "type": GH, "repo": "zaproxy/zaproxy", "asset": r"ZAP_[0-9.]+_Linux\.tar\.gz$",
     "archive": "tar.gz", "appli": {"dossier": "/opt/zaproxy", "lanceur": "zap.sh", "commande": "zaproxy",
                                    "graphique": True}},
    {"id": "feroxbuster", "nom": "feroxbuster", "cat": "web", "desc": "Recherche de contenu caché",
     "type": GH, "repo": "epi052/feroxbuster", "asset": r"^x86_64-linux-feroxbuster\.tar\.gz$",
     "archive": "tar.gz", "binaires": {"feroxbuster": "feroxbuster"}},
    {"id": "wpscan", "nom": "WPScan", "cat": "web", "desc": "Audit de sites WordPress",
     "type": "gem", "gem": "wpscan"},
    # --- Exploitation -------------------------------------------------------------------------
    {"id": "metasploit", "nom": "Metasploit Framework", "cat": "exploit", "desc": "Cadre d'exploitation",
     "type": "apt", "paquet": "metasploit-framework", "commande": "msfconsole",
     "depot": {"nom": "metasploit-framework",
               "url": "https://downloads.metasploit.com/data/releases/metasploit-framework/apt",
               "suite": "lucid", "composants": "main",
               "cle": "metasploit.asc", "empreinte": "97B32012EA1176F053727A95C048F0B49DEEC457"}},
    {"id": "exploitdb", "nom": "Exploit-DB (searchsploit)", "cat": "exploit", "desc": "Base d'exploits hors ligne",
     "type": "git", "url": "https://gitlab.com/exploit-database/exploitdb.git", "gitlab": "exploit-database/exploitdb",
     "branche": "main", "dossier": "/opt/exploitdb", "liens": {"searchsploit": "searchsploit"}},
    # --- Mots de passe -----------------------------------------------------------------------
    {"id": "seclists", "nom": "SecLists", "cat": "mdp", "desc": "Listes de mots, charges et identifiants",
     "type": "git", "url": "https://github.com/danielmiessler/SecLists.git", "repo": "danielmiessler/SecLists",
     "dossier": "/usr/share/seclists"},
    {"id": "nth", "nom": "Name-That-Hash", "cat": "mdp", "desc": "Identification de type d'empreinte",
     "type": "pipx", "pypi": "name-that-hash", "commande": "nth"},
    # --- Réseau interne et Active Directory --------------------------------------------------
    {"id": "netexec", "nom": "NetExec", "cat": "interne", "desc": "Audit des réseaux Windows (successeur de CrackMapExec)",
     "type": "pipx-git", "repo": "Pennyw0rth/NetExec", "commande": "nxc"},
    {"id": "impacket", "nom": "Impacket", "cat": "interne", "desc": "Protocoles Windows (secretsdump, psexec…)",
     "type": "pipx", "pypi": "impacket", "commande": "secretsdump.py"},
    {"id": "responder", "nom": "Responder", "cat": "interne", "desc": "Empoisonnement LLMNR/NBT-NS/mDNS",
     "type": "git", "url": "https://github.com/lgandx/Responder.git", "repo": "lgandx/Responder",
     "branche": "master", "dossier": "/opt/responder", "venv": "requirements.txt",
     "liens": {"responder": "Responder.py"}},
    {"id": "evil-winrm", "nom": "Evil-WinRM", "cat": "interne", "desc": "Shell WinRM pour tests d'intrusion",
     "type": "gem", "gem": "evil-winrm"},
    {"id": "bloodhound-python", "nom": "BloodHound.py", "cat": "interne", "desc": "Collecte Active Directory pour BloodHound",
     "type": "pipx", "pypi": "bloodhound", "commande": "bloodhound-python"},
    {"id": "certipy", "nom": "Certipy", "cat": "interne", "desc": "Audit des services de certificats AD",
     "type": "pipx", "pypi": "certipy-ad", "commande": "certipy"},
    {"id": "enum4linux-ng", "nom": "enum4linux-ng", "cat": "interne", "desc": "Énumération SMB et Windows",
     "type": "pipx-git", "repo": "cddmp/enum4linux-ng", "commande": "enum4linux-ng"},
    {"id": "mitm6", "nom": "mitm6", "cat": "interne", "desc": "Attaque IPv6 sur réseaux Windows",
     "type": "pipx", "pypi": "mitm6", "commande": "mitm6"},
    {"id": "coercer", "nom": "Coercer", "cat": "interne", "desc": "Coercition d'authentification Windows",
     "type": "pipx", "pypi": "coercer", "commande": "Coercer"},
    {"id": "kerbrute", "nom": "Kerbrute", "cat": "interne", "desc": "Énumération Kerberos",
     "type": GH, "repo": "ropnop/kerbrute", "asset": r"^kerbrute_linux_amd64$",
     "archive": "brut", "binaires": {"*": "kerbrute"}},
    # --- Pivot et post-exploitation ----------------------------------------------------------
    {"id": "chisel", "nom": "Chisel", "cat": "trafic", "desc": "Tunnels TCP/UDP sur HTTP",
     "type": GH, "repo": "jpillora/chisel", "asset": r"chisel_.*_linux_amd64\.deb$", "archive": "deb"},
    {"id": "ligolo-ng", "nom": "Ligolo-ng", "cat": "trafic", "desc": "Pivot réseau par interface TUN",
     "type": GH, "repo": "nicocha30/ligolo-ng", "asset": r"ligolo-ng_proxy_.*_linux_amd64\.tar\.gz$",
     "archive": "tar.gz", "binaires": {"proxy": "ligolo-proxy"}},
    {"id": "pspy", "nom": "pspy", "cat": "exploit", "desc": "Surveillance de processus sans droits root (à transférer)",
     "type": GH, "repo": "DominicBreuker/pspy", "asset": r"^pspy64$", "archive": "fichier",
     "fichier": "/usr/share/hopos-outils/pspy/pspy64"},
    {"id": "linpeas", "nom": "LinPEAS", "cat": "exploit", "desc": "Recherche d'élévation de privilèges Linux (à transférer)",
     "type": GH, "repo": "peass-ng/PEASS-ng", "asset": r"^linpeas\.sh$", "archive": "fichier",
     "fichier": "/usr/share/hopos-outils/peass/linpeas.sh"},
    {"id": "winpeas", "nom": "WinPEAS", "cat": "exploit", "desc": "Recherche d'élévation de privilèges Windows (à transférer)",
     "type": GH, "repo": "peass-ng/PEASS-ng", "asset": r"^winPEASany\.exe$", "archive": "fichier",
     "fichier": "/usr/share/hopos-outils/peass/winPEASany.exe"},
    {"id": "mitmproxy", "nom": "mitmproxy", "cat": "trafic", "desc": "Proxy d'interception HTTPS interactif",
     "type": "pipx", "pypi": "mitmproxy", "commande": "mitmproxy"},
    # --- Rétro-ingénierie et forensique ------------------------------------------------------
    {"id": "ghidra", "nom": "Ghidra", "cat": "forensique", "desc": "Rétro-ingénierie de binaires (NSA)",
     "type": GH, "repo": "NationalSecurityAgency/ghidra", "asset": r"ghidra_.*_PUBLIC_.*\.zip$",
     "archive": "zip", "appli": {"dossier": "/opt/ghidra", "lanceur": "ghidraRun", "commande": "ghidra",
                                 "graphique": True}},
    {"id": "radare2", "nom": "radare2", "cat": "forensique", "desc": "Rétro-ingénierie en ligne de commande",
     "type": GH, "repo": "radareorg/radare2", "asset": r"^radare2_.*_amd64\.deb$", "archive": "deb"},
    {"id": "jadx", "nom": "JADX", "cat": "forensique", "desc": "Décompilation d'applications Android",
     "type": GH, "repo": "skylot/jadx", "asset": r"^jadx-[0-9.]+\.zip$",
     "archive": "zip", "appli": {"dossier": "/opt/jadx", "lanceur": "bin/jadx-gui", "commande": "jadx-gui",
                                 "graphique": True, "autres": {"jadx": "bin/jadx"}}},
    {"id": "volatility3", "nom": "Volatility 3", "cat": "forensique", "desc": "Analyse de mémoire vive",
     "type": "pipx", "pypi": "volatility3", "commande": "vol"},
    {"id": "trufflehog", "nom": "TruffleHog", "cat": "forensique", "desc": "Recherche de secrets dans le code",
     "type": GH, "repo": "trufflesecurity/trufflehog", "asset": r"trufflehog_.*_linux_amd64\.tar\.gz$",
     "archive": "tar.gz", "binaires": {"trufflehog": "trufflehog"}},
    {"id": "gef", "nom": "GEF", "cat": "forensique", "desc": "Extension de GDB pour l'exploitation",
     "type": "gh-brut", "repo": "hugsy/gef", "chemin": "gef.py", "fichier": "/usr/share/hopos-outils/gef/gef.py"},
    # --- Sans fil -----------------------------------------------------------------------------
    {"id": "kismet", "nom": "Kismet", "cat": "sansfil", "desc": "Détection et analyse sans fil",
     "type": "apt", "paquet": "kismet", "commande": "kismet",
     "depot": {"nom": "kismet", "url": "https://www.kismetwireless.net/repos/apt/release/trixie",
               "suite": "trixie", "composants": "main",
               "cle": "kismet.asc", "empreinte": "ADA09A0E9B80ACCCE8FE6BB65345B8BF43403B93"}},
]


def gh(chemin: str):
    return json.loads(subprocess.run(["gh", "api", chemin], check=True, capture_output=True, text=True).stdout)


def http_json(url: str):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return json.load(r)


def sha256_distant(url: str) -> str:
    """Empreinte calculée en téléchargeant (seulement si l'auteur n'en publie pas)."""
    h = hashlib.sha256()
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=300) as r:
        while bloc := r.read(1 << 20):
            h.update(bloc)
    return h.hexdigest()


def resoudre(o: dict) -> dict:
    t = o["type"]
    if t == GH:
        rel = gh(f"repos/{o['repo']}/releases/latest")
        a = [x for x in rel["assets"] if re.search(o["asset"], x["name"])]
        if len(a) != 1:
            raise SystemExit(f"{o['id']} : {len(a)} fichiers correspondent à {o['asset']}")
        a = a[0]
        sha = (a.get("digest") or "").removeprefix("sha256:") or sha256_distant(a["browser_download_url"])
        return {"version": rel["tag_name"], "url": a["browser_download_url"], "sha256": sha, "nom_fichier": a["name"]}
    if t == "gh-brut":
        rel = gh(f"repos/{o['repo']}/releases/latest")
        url = f"https://raw.githubusercontent.com/{o['repo']}/{rel['tag_name']}/{o['chemin']}"
        return {"version": rel["tag_name"], "url": url, "sha256": sha256_distant(url)}
    if t == "pipx":
        return {"version": http_json(f"https://pypi.org/pypi/{o['pypi']}/json")["info"]["version"]}
    if t == "pipx-git":
        rel = gh(f"repos/{o['repo']}/releases/latest")
        commit = gh(f"repos/{o['repo']}/commits/{rel['tag_name']}")["sha"]
        return {"version": rel["tag_name"], "commit": commit, "url": f"https://github.com/{o['repo']}.git"}
    if t == "gem":
        return {"version": http_json(f"https://rubygems.org/api/v1/gems/{o['gem']}.json")["version"]}
    if t == "git":
        if "gitlab" in o:
            c = http_json(f"https://gitlab.com/api/v4/projects/{o['gitlab'].replace('/', '%2F')}/repository/branches/{o['branche']}")["commit"]
            return {"version": c["committed_date"][:10], "commit": c["id"]}
        if "branche" in o:
            c = gh(f"repos/{o['repo']}/commits/{o['branche']}")
            return {"version": c["commit"]["committer"]["date"][:10], "commit": c["sha"]}
        rel = gh(f"repos/{o['repo']}/releases/latest")
        return {"version": rel["tag_name"], "commit": gh(f"repos/{o['repo']}/commits/{rel['tag_name']}")["sha"]}
    if t == "burp":
        d = http_json("https://portswigger.net/burp/releases/data?lastId=-1&pageSize=20")
        for r in d["ResultSet"]["Results"]:
            if "Stable" not in (r.get("releaseChannels") or []):
                continue
            for b in r["builds"]:
                if b["BuildCategoryPlatform"] == "Linux" and b["BuildCategoryId"] == "desktop":
                    v = b["Version"]
                    return {"version": v, "sha256": b["Sha256Checksum"],
                            "url": f"https://portswigger.net/burp/releases/download?product=desktop&version={v}&type=Linux"}
        raise SystemExit("burpsuite : aucune version stable Linux")
    if t == "apt":
        return {"version": "dépôt"}
    raise SystemExit(f"type inconnu : {t}")


def main() -> int:
    outils = []
    for o in CATALOGUE:
        r = resoudre(o)
        print(f"  {o['id']:<18} {r['version']}", file=sys.stderr)
        outils.append({**o, **r})
    SORTIE.parent.mkdir(parents=True, exist_ok=True)
    SORTIE.write_text(json.dumps({"format": 1, "outils": outils}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"→ {SORTIE.relative_to(RACINE)} ({len(outils)} outils)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

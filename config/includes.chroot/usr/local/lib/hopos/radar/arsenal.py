"""hopOS Arsenal : moteur d'orchestration des outils offensifs de Kali pour pentest autorisé.

Objectif : permettre à un pentester de tester une cible (énumération, force brute,
audit web, exploitation guidée, cassage de mots de passe hors ligne) pour corriger les
failles AVANT un attaquant, dans un cadre strictement autorisé.

Garde-fous (non contournables depuis l'interface) :
- toute action réseau exige une CIBLE dans le périmètre d'une mission active et dans sa
  fenêtre horaire (contrôle délégué à « hopos scope », déjà testé) ; sans mission, une
  attestation d'autorisation explicite est demandée pour chaque cible ;
- aucune commande n'est passée à un shell : arguments en listes, cible validée ;
- débits et volumes bornés par défaut (pas de déni de service, pas de ciblage de masse) ;
- chaque commande lancée est journalisée (horodatage, cible, outil).

Ce module APPELLE des outils installés (nmap, hydra, nikto, nuclei, netexec, sqlmap,
gobuster, wpscan, john, hashcat…). Il n'implémente aucune technique d'attaque lui-même.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import netinfo

HOPOS = "/usr/local/bin/hopos"
LOG_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "hopos" / "arsenal"
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
PORT_RE = re.compile(r"^\d{1,5}$")

WORDLISTS = {
    "passwords": [
        ("rockyou (14 M, classique)", "/usr/share/wordlists/rockyou.txt"),
        ("fasttrack (court, rapide)", "/usr/share/wordlists/fasttrack.txt"),
        ("SecLists — top 10 000", "/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-10000.txt"),
        ("SecLists — défauts constructeurs", "/usr/share/seclists/Passwords/Default-Credentials/default-passwords.txt"),
    ],
    "users": [
        ("SecLists — top utilisateurs", "/usr/share/seclists/Usernames/top-usernames-shortlist.txt"),
        ("SecLists — noms courants", "/usr/share/seclists/Usernames/Names/names.txt"),
    ],
    "web": [
        ("dirb — common", "/usr/share/wordlists/dirb/common.txt"),
        ("dirb — big", "/usr/share/wordlists/dirb/big.txt"),
        ("SecLists — raft petit", "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt"),
        ("SecLists — raft moyen", "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"),
    ],
}


def available_wordlists(kind: str) -> list[tuple[str, str]]:
    return [(lbl, p) for lbl, p in WORDLISTS.get(kind, []) if Path(p).is_file()]


def default_wordlist(kind: str) -> str:
    wl = available_wordlists(kind)
    return wl[0][1] if wl else ""


# --------------------------------------------------------------------- périmètre

def mission_state() -> dict:
    """État de la mission active via la console hopos (ou « aucune »)."""
    if not Path(HOPOS).exists():
        return {"active": False, "reason": "console hopos absente"}
    try:
        import json
        p = subprocess.run([HOPOS, "--json", "mission", "status"], capture_output=True, text=True,
                           timeout=15, stdin=subprocess.DEVNULL, check=False, env=netinfo.C_ENV)
        data = json.loads(p.stdout or "{}")
        return {"active": bool(data.get("mission")), **data}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {"active": False, "reason": "indisponible"}


def scope_check(target: str) -> tuple[bool, str]:
    """(autorisé, raison). Délègue à « hopos scope » : respecte périmètre ET fenêtre horaire.

    Sans mission active, hopos renvoie « autorisé » : l'appelant exige alors une attestation.
    """
    if not target or not Path(HOPOS).exists():
        return True, ""
    p = subprocess.run([HOPOS, "--json", "scope", "--", target], capture_output=True, text=True,
                       timeout=15, stdin=subprocess.DEVNULL, check=False, env=netinfo.C_ENV)
    if p.returncode == 3:
        reason = ""
        try:
            import json
            reason = json.loads(p.stdout or "{}").get("raison", "")
        except ValueError:
            pass
        return False, reason or "cible hors du périmètre ou de la fenêtre de la mission"
    return True, ""


# --------------------------------------------------------------------- catalogue

def _f(name, label, kind="text", default="", **extra):
    return {"name": name, "label": label, "kind": kind, "default": default, **extra}


class Tool:
    def __init__(self, tid, label, category, binary, summary, fields, build,
                 target_field="host", net=True, findings=None, danger="moyen"):
        self.id, self.label, self.category = tid, label, category
        self.binary, self.summary = binary, summary
        self.fields, self._build = fields, build
        self.target_field, self.net = target_field, net
        self._findings = findings or (lambda out: [])
        self.danger = danger

    @property
    def installed(self) -> bool:
        return shutil.which(self.binary) is not None

    def target(self, ctx: dict) -> str:
        val = ctx.get(self.target_field, "")
        if self.target_field == "url":
            return re.sub(r"^[a-z]+://", "", val, flags=re.I).split("/")[0].split(":")[0]
        return val

    def argv(self, ctx: dict) -> list[str]:
        return self._build(ctx)

    def findings(self, output: str) -> list[str]:
        try:
            return self._findings(output)[:50]
        except Exception:  # noqa: BLE001
            return []


def _grep(patterns):
    rx = [re.compile(p, re.I | re.M) for p in patterns]
    def run(out):
        hits = []
        for line in out.splitlines():
            if any(r.search(line) for r in rx):
                hits.append(netinfo.clean_text(line.strip(), 200))
        return list(dict.fromkeys(hits))
    return run


def _hydra_argv(service):
    def build(ctx):
        argv = ["hydra", "-t", str(min(16, max(1, int(ctx.get("tasks", "4") or 4)))), "-f", "-I"]
        user, userlist = ctx.get("user", "").strip(), ctx.get("userlist", "").strip()
        if user:
            argv += ["-l", user]
        elif userlist:
            argv += ["-L", userlist]
        else:
            argv += ["-L", default_wordlist("users")]
        argv += ["-P", ctx.get("passlist", "").strip() or default_wordlist("passwords")]
        port = ctx.get("port", "").strip()
        if port:
            argv += ["-s", port]
        if service == "http-post-form":
            argv += [ctx["host"], "http-post-form", ctx.get("form", "")]
        else:
            argv += [f"{service}://{ctx['host']}"]
        return argv
    return build


TOOLS = [
    # -------------------------------------------------- Énumération
    Tool("nmap-services", "Scan services et versions", "Énumération", "nmap",
         "Ports ouverts, services et versions (base de toute attaque).",
         [_f("host", "Cible (IP ou domaine)"), _f("ports", "Ports (vide = top 1000)", default="")],
         lambda c: ["nmap", "-sV", "-sC", "-Pn", "-T4"] + (["-p", c["ports"]] if c.get("ports") else []) + [c["host"]],
         findings=_grep([r"\bopen\b", r"\|_?.*(CVE|VULNERABLE)"]), danger="faible"),
    Tool("nmap-vuln", "Recherche de vulnérabilités (nmap)", "Énumération", "nmap",
         "Scripts nmap « vuln » : failles connues sur les services ouverts.",
         [_f("host", "Cible")],
         lambda c: ["nmap", "-sV", "--script", "vuln", "-Pn", "-T4", c["host"]],
         findings=_grep([r"VULNERABLE", r"CVE-\d{4}-\d+", r"\bstate: likely"]), danger="moyen"),
    Tool("enum-smb", "Énumération SMB / Windows", "Énumération", "netexec",
         "Partages, sessions nulles, politique de mots de passe (netexec / CrackMapExec).",
         [_f("host", "Cible"), _f("user", "Utilisateur (vide = session nulle)", default=""),
          _f("password", "Mot de passe", kind="password", default="")],
         lambda c: ["netexec", "smb", c["host"], "-u", c.get("user", ""), "-p", c.get("password", ""),
                    "--shares", "--pass-pol"],
         findings=_grep([r"\[\+\]", r"READ|WRITE", r"Pwn3d", r"signing"]), danger="moyen"),
    Tool("enum-snmp", "Chaînes SNMP (onesixtyone)", "Énumération", "onesixtyone",
         "Teste les chaînes de communauté SNMP courantes (public, private…).",
         [_f("host", "Cible")],
         lambda c: ["onesixtyone", c["host"], "public", "private", "manager", "cisco"],
         findings=_grep([r"\[.*\]"]), danger="faible"),
    # -------------------------------------------------- Force brute
    Tool("hydra-ssh", "Force brute SSH", "Force brute", "hydra",
         "Teste des couples identifiant / mot de passe sur SSH.",
         [_f("host", "Cible"), _f("port", "Port", default="22"),
          _f("user", "Utilisateur unique (optionnel)", default=""),
          _f("userlist", "Liste d'utilisateurs", kind="wordlist", wl="users"),
          _f("passlist", "Liste de mots de passe", kind="wordlist", wl="passwords"),
          _f("tasks", "Connexions parallèles (max 16)", default="4")],
         _hydra_argv("ssh"), findings=_grep([r"\[\d+\]\[ssh\].*login:"]), danger="eleve"),
    Tool("hydra-ftp", "Force brute FTP", "Force brute", "hydra",
         "Teste des couples identifiant / mot de passe sur FTP.",
         [_f("host", "Cible"), _f("port", "Port", default="21"),
          _f("user", "Utilisateur unique (optionnel)", default=""),
          _f("userlist", "Liste d'utilisateurs", kind="wordlist", wl="users"),
          _f("passlist", "Liste de mots de passe", kind="wordlist", wl="passwords"),
          _f("tasks", "Connexions parallèles (max 16)", default="4")],
         _hydra_argv("ftp"), findings=_grep([r"\[\d+\]\[ftp\].*login:"]), danger="eleve"),
    Tool("hydra-rdp", "Force brute RDP", "Force brute", "hydra",
         "Teste des couples identifiant / mot de passe sur le Bureau à distance (RDP).",
         [_f("host", "Cible"), _f("port", "Port", default="3389"),
          _f("user", "Utilisateur unique (optionnel)", default=""),
          _f("userlist", "Liste d'utilisateurs", kind="wordlist", wl="users"),
          _f("passlist", "Liste de mots de passe", kind="wordlist", wl="passwords"),
          _f("tasks", "Connexions parallèles (max 4 conseillé)", default="2")],
         _hydra_argv("rdp"), findings=_grep([r"\[\d+\]\[rdp\].*login:"]), danger="eleve"),
    Tool("hydra-form", "Force brute formulaire web", "Force brute", "hydra",
         "Teste un formulaire de connexion web. Champ « form » : chemin:paramètres:motif-d'échec "
         "(ex. /login:user=^USER^&pass=^PASS^:Invalid).",
         [_f("host", "Cible (hôte)"), _f("port", "Port", default="80"),
          _f("form", "chemin:paramètres:motif-échec", default="/login:username=^USER^&password=^PASS^:F=incorrect"),
          _f("user", "Utilisateur unique (optionnel)", default=""),
          _f("userlist", "Liste d'utilisateurs", kind="wordlist", wl="users"),
          _f("passlist", "Liste de mots de passe", kind="wordlist", wl="passwords"),
          _f("tasks", "Connexions parallèles", default="8")],
         _hydra_argv("http-post-form"), findings=_grep([r"\[\d+\]\[http-post-form\].*login:"]), danger="eleve"),
    # -------------------------------------------------- Web
    Tool("web-nikto", "Audit serveur web (Nikto)", "Web", "nikto",
         "Serveur web : fichiers dangereux, mauvaises configurations, logiciels obsolètes.",
         [_f("url", "URL (http(s)://…)")],
         lambda c: ["nikto", "-h", c["url"], "-maxtime", "600s", "-ask", "no"],
         target_field="url", findings=_grep([r"^\+ "]), danger="moyen"),
    Tool("web-nuclei", "Scan de failles web (Nuclei)", "Web", "nuclei",
         "Modèles de failles connues (CVE, expositions, mauvaises configurations).",
         [_f("url", "URL"), _f("severity", "Gravité minimale", default="medium,high,critical")],
         lambda c: ["nuclei", "-u", c["url"], "-severity", c.get("severity", "medium,high,critical"),
                    "-nc", "-stats", "-rl", "50"],
         target_field="url", findings=_grep([r"\[(critical|high|medium)\]"]), danger="moyen"),
    Tool("web-dir", "Découverte de répertoires (gobuster)", "Web", "gobuster",
         "Cherche les pages et dossiers cachés du site.",
         [_f("url", "URL"), _f("wordlist", "Liste de chemins", kind="wordlist", wl="web"),
          _f("ext", "Extensions (ex. php,txt)", default="")],
         lambda c: ["gobuster", "dir", "-q", "-u", c["url"], "-w", c.get("wordlist") or default_wordlist("web"),
                    "-t", "30"] + (["-x", c["ext"]] if c.get("ext") else []),
         target_field="url", findings=_grep([r"\(Status: (200|301|302|401|403)\)", r"^/\S"]), danger="faible"),
    Tool("web-wpscan", "Audit WordPress (WPScan)", "Web", "wpscan",
         "Détecte version, extensions et comptes WordPress vulnérables.",
         [_f("url", "URL du site WordPress")],
         lambda c: ["wpscan", "--url", c["url"], "--no-banner", "--random-user-agent",
                    "--enumerate", "vp,u", "--format", "cli-no-color"],
         target_field="url", findings=_grep([r"\[!\]", r"vulnerab", r"User\(s\) Identified"]), danger="moyen"),
    Tool("web-sqlmap", "Détection d'injection SQL (sqlmap)", "Web", "sqlmap",
         "Teste une URL ou un paramètre contre l'injection SQL (niveau et risque bas).",
         [_f("url", "URL avec paramètre (ex. page.php?id=1)"), _f("data", "Données POST (optionnel)", default="")],
         lambda c: ["sqlmap", "-u", c["url"], "--batch", "--level", "1", "--risk", "1",
                    "--random-agent"] + (["--data", c["data"]] if c.get("data") else []),
         target_field="url", findings=_grep([r"is vulnerable", r"Parameter:", r"back-end DBMS"]), danger="moyen"),
    # -------------------------------------------------- Mots de passe (hors ligne, pas de réseau)
    Tool("crack-john", "Cassage de mots de passe (John)", "Mots de passe", "john",
         "Casse un fichier de hachés récupéré pendant la mission (hors ligne, sans réseau). "
         "Détection automatique du format.",
         [_f("hashfile", "Fichier de hachés", kind="file"),
          _f("wordlist", "Dictionnaire", kind="wordlist", wl="passwords")],
         lambda c: ["john", f"--wordlist={c.get('wordlist') or default_wordlist('passwords')}", c["hashfile"]],
         net=False, findings=_grep([r"\S+\s+\(\S+\)"]), danger="faible"),
    Tool("crack-hashcat", "Cassage GPU (hashcat)", "Mots de passe", "hashcat",
         "Casse un fichier de hachés avec hashcat. Indiquez le mode (ex. 0=MD5, 1000=NTLM, 1800=sha512crypt).",
         [_f("hashfile", "Fichier de hachés", kind="file"), _f("mode", "Mode (-m)", default="0"),
          _f("wordlist", "Dictionnaire", kind="wordlist", wl="passwords")],
         lambda c: ["hashcat", "-m", str(int(c.get("mode", "0") or 0)), "-a", "0", "--quiet",
                    c["hashfile"], c.get("wordlist") or default_wordlist("passwords")],
         net=False, findings=_grep([r"^[0-9a-f]+:\S+", r":\S+$"]), danger="faible"),
]

TOOLS_BY_ID = {t.id: t for t in TOOLS}
CATEGORIES = list(dict.fromkeys(t.category for t in TOOLS))


def validate(tool: Tool, ctx: dict) -> str:
    """Renvoie « » si le contexte est valide, sinon le message d'erreur."""
    for field in tool.fields:
        name, val = field["name"], str(ctx.get(field["name"], "")).strip()
        if field["kind"] == "file":
            if not val or not Path(val).is_file():
                return f"Fichier introuvable : {field['label']}."
            continue
        if field["kind"] == "wordlist" and val and not Path(val).is_file():
            return f"Dictionnaire introuvable : {val}."
    host = ctx.get("host", "").strip()
    if tool.net and tool.target_field == "host":
        if not host or not HOST_RE.match(host):
            return "Cible manquante ou invalide."
    if tool.target_field == "url" and not re.match(r"^https?://", ctx.get("url", "").strip(), re.I):
        return "URL invalide (commencez par http:// ou https://)."
    if ctx.get("port") and not PORT_RE.match(str(ctx["port"]).strip()):
        return "Port invalide."
    return ""


class Attack:
    """Une exécution d'outil : validation, périmètre, flux de sortie, résultats, journal."""

    def __init__(self, tool: Tool, ctx: dict, on_line=None, on_end=None):
        self.tool, self.ctx = tool, ctx
        self.on_line, self.on_end = on_line, on_end
        self.proc: subprocess.Popen | None = None
        self.lines: list[str] = []
        self.findings: list[str] = []
        self.started = 0.0
        self.returncode: int | None = None
        LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.log_path = LOG_DIR / f"{stamp}-{tool.id}.log"

    def start(self) -> None:
        argv = self.tool.argv(self.ctx)
        self.started = time.time()
        self._journal(argv)
        header = f"$ {' '.join(argv)}\n"
        self._emit(header)
        fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._logf = os.fdopen(fd, "a", encoding="utf-8", errors="replace")
        self._logf.write(f"# {datetime.now(timezone.utc).isoformat()}  cible={self.tool.target(self.ctx)}\n{header}")
        env = {**netinfo.C_ENV, "HOME": str(Path.home())}
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                     stdin=subprocess.DEVNULL, bufsize=1, errors="replace", env=env,
                                     start_new_session=True)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in self.proc.stdout:  # type: ignore[union-attr]
            clean = netinfo.clean_text(line.rstrip("\n"), 500)
            self.lines.append(clean)
            self._logf.write(clean + "\n")
            self._emit(clean + "\n")
        self.proc.wait()
        self.returncode = self.proc.returncode
        self.findings = self.tool.findings("\n".join(self.lines))
        self._logf.close()
        if self.on_end:
            self.on_end(self)

    def _emit(self, text: str) -> None:
        if self.on_line:
            self.on_line(text)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            import signal
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                self.proc.terminate()

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _journal(self, argv: list[str]) -> None:
        if Path(HOPOS).exists():
            try:
                subprocess.run([HOPOS, "note", self.tool.target(self.ctx) or "local",
                                f"[Arsenal] {self.tool.label} : {' '.join(argv)}"],
                               timeout=10, stdin=subprocess.DEVNULL, capture_output=True, check=False,
                               env=netinfo.C_ENV)
            except (OSError, subprocess.TimeoutExpired):
                pass

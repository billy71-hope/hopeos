"""hopos update — mise à jour complète et sûre de hopOS.

Ordre : garde-fous OPSEC → contrôle d'intégrité AVANT (détecte une altération) → système Debian et outils de sécurité →
Claude Code → outils pipx → antivirus → versions GitHub (signalées, jamais installées
sans vérification) → nouvelle base d'intégrité → journal.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path

from .common import HoposError, emit, get_profile, journal, need_root, notify, run, which

STATE = Path("/var/lib/hopos/last-update")
PINNED = {  # outils installés hors dépôts : version figée à la construction
    "OpenSnitch": ("evilsocket/opensnitch", "v1.8.0"),
    "PhoneInfoga": ("sundowndev/phoneinfoga", "v2.11.0"),
    "waybackurls": ("tomnomnom/waybackurls", "v0.1.0"),
}
APT_KEEP_CONF = ["-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]
PIPX_ENV = {"PIPX_HOME": "/opt/pipx", "PIPX_BIN_DIR": "/usr/local/bin", "PIPX_MAN_DIR": "/usr/local/share/man"}


def last_update_days() -> float | None:
    try:
        return (time.time() - STATE.stat().st_mtime) / 86400
    except OSError:
        return None


def _step(title: str) -> None:
    print(f"\n━━ {title} " + "━" * max(0, 60 - len(title)))


def _live(args: list[str], env: dict | None = None) -> int:
    """Exécution visible (progression affichée), sans shell."""
    full_env = os.environ.copy()
    full_env.update(env or {})
    try:
        return subprocess.run(args, env=full_env, check=False).returncode
    except FileNotFoundError:
        print(f"  {args[0]} introuvable")
        return 127


def _latest_release(repo: str) -> str | None:
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest",
                                     headers={"Accept": "application/vnd.github+json",
                                              "User-Agent": "hopos-update"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.load(resp).get("tag_name")
    except Exception:
        return None


def _mission_active() -> str | None:
    from .mission import active_name
    from .security import vault_is_open

    name = active_name()
    return name if name and vault_is_open(name) else None


def check(as_json: bool) -> int:
    """Ce qui peut être mis à jour (lecture seule, sans sudo)."""
    upg = run(["apt", "list", "--upgradable"], timeout=60).stdout
    pkgs = [l for l in upg.splitlines() if "/" in l]
    security = [l for l in pkgs if "security" in l]
    days = last_update_days()
    releases = {}
    for name, (repo, pinned) in PINNED.items():
        latest = _latest_release(repo)
        releases[name] = (f"{pinned} → {latest} disponible" if latest and latest != pinned
                          else f"{pinned} (à jour)" if latest else f"{pinned} (vérification impossible)")
    data = {
        "paquets à mettre à jour": len(pkgs),
        "dont sécurité": len(security),
        "dernière mise à jour": "jamais" if days is None else f"il y a {days:.0f} jour(s)",
        **{f"version {k}": v for k, v in releases.items()},
    }
    emit(data, as_json)
    if not as_json:
        print("\nPour tout mettre à jour : sudo hopos update")
    return 0


def update(force: bool, skip_aide: bool) -> int:
    need_root("hopos update")
    prof = get_profile()
    mission = _mission_active()
    if not force and (prof == "client" or mission):
        raise HoposError(
            f"Mise à jour bloquée ({'profil client' if prof == 'client' else 'mission ' + mission} actif) : "
            "le trafic de mise à jour peut révéler votre présence. Changez de profil "
            "(sudo hopos profile maison) ou forcez avec --force.")
    journal("update-start", f"profil {prof}")
    report: dict[str, str] = {}
    aide_db = Path("/var/lib/aide/aide.db")

    # 1. Intégrité AVANT : une altération doit être détectée avant d'être « validée » par la nouvelle base
    if aide_db.exists() and not skip_aide and which("aide"):
        _step("1/7 Contrôle d'intégrité (AIDE) avant mise à jour")
        res = run(["aide", "--config", "/etc/aide/aide.conf", "--check"], timeout=3600)
        if res.returncode not in (0,):
            print(res.stdout[-3000:])
            print("\n⚠ AIDE signale des fichiers modifiés depuis la dernière base.")
            print("  Vérifiez-les AVANT de continuer (la mise à jour va recalculer la base).")
            # Sans terminal (interface graphique), personne ne peut valider : on s'arrête.
            if not os.isatty(0) or input("Continuer quand même ? [o/N] ").strip().lower() not in ("o", "oui"):
                if not os.isatty(0):
                    print("Mise à jour arrêtée : vérifiez ces fichiers, puis relancez « sudo hopos update » "
                          "dans un terminal pour valider.")
                journal("update-abort", "AIDE: modifications non validées")
                return 2
            report["Intégrité avant"] = "MODIFICATIONS signalées (validées par vous)"
        else:
            report["Intégrité avant"] = "aucune modification"
    else:
        report["Intégrité avant"] = "ignorée (base absente ou --skip-aide)"

    # 2. Système (configurations hopOS conservées)
    _step("2/7 Système et outils de sécurité")
    env = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
    code = _live(["apt-get", "update"], env)
    if code == 0:
        code = _live(["apt-get", "-y", *APT_KEEP_CONF, "full-upgrade"], env)
        _live(["apt-get", "-y", "autoremove", "--purge"], env)
        _live(["apt-get", "clean"], env)
    report["Système"] = "à jour" if code == 0 else f"ÉCHEC (code {code})"
    # Outils hors Debian (Metasploit, Burp Suite, nuclei…) : versions du manifeste signé hopos-outils
    if which("hopos-outils"):
        c = _live(["hopos-outils", "maj"], env)
        report["Outils de sécurité"] = {0: "à jour", 2: "REFUSÉ (empreinte invalide)"}.get(c, f"incomplet (code {c})")

    # 3. Claude Code (hopAI)
    _step("3/7 Claude Code")
    if which("npm"):
        code = _live(["npm", "install", "-g", "--no-fund", "--no-audit", "--allow-scripts=@anthropic-ai/claude-code", "@anthropic-ai/claude-code@latest"])
        ver = run(["claude", "--version"], timeout=30).stdout.strip()
        report["Claude Code"] = ver or ("à jour" if code == 0 else "ÉCHEC")

    # 4. Outils Python hors dépôts (OSINT, frida)
    _step("4/7 Outils pipx (OSINT)")
    if which("pipx") and Path("/opt/pipx").is_dir():
        code = _live(["pipx", "upgrade-all"], PIPX_ENV)
        run(["chmod", "-R", "go=rX", "/opt/pipx"], timeout=120)
        report["Outils pipx"] = "à jour" if code == 0 else "partiel (voir ci-dessus)"

    # 5. Antivirus
    _step("5/7 Signatures antivirus")
    run(["systemctl", "restart", "clamav-freshclam.service"], timeout=120)
    report["Antivirus"] = "signatures rafraîchies"

    # 6. Versions des outils GitHub : signalées, pas installées sans empreinte vérifiée
    _step("6/7 Outils hors dépôts (GitHub)")
    news = []
    for name, (repo, pinned) in PINNED.items():
        latest = _latest_release(repo)
        if latest and latest != pinned:
            news.append(f"{name} {latest}")
            print(f"  ↑ {name} : {pinned} → {latest} (mise à jour manuelle après vérification de l'empreinte)")
        else:
            print(f"  ✔ {name} {pinned}")
    report["Hors dépôts"] = ("nouvelles versions : " + ", ".join(news)) if news else "à jour"

    # 7. Nouvelle base d'intégrité, pour éviter les fausses alertes liées à la mise à jour
    _step("7/7 Nouvelle base d'intégrité")
    if aide_db.exists() and which("aideinit"):
        code = _live(["aideinit", "--yes", "--force"])
        report["Base AIDE"] = "recalculée" if code == 0 else "ÉCHEC"
    else:
        report["Base AIDE"] = "non initialisée (système live ?)"

    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.touch()
    reboot = Path("/var/run/reboot-required").exists()
    report["Redémarrage"] = "NÉCESSAIRE (nouveau noyau ou bibliothèques)" if reboot else "inutile"
    journal("update-done", "; ".join(f"{k}: {v}" for k, v in report.items()))
    _step("Résumé")
    emit(report, False)
    notify("Mise à jour hopOS terminée", "Redémarrage nécessaire" if reboot else "Système à jour")
    return 0

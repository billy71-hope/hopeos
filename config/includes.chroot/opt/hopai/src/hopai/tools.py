"""Outils locaux de hopAI.

Principes de sécurité :
- les outils d'information sont en LECTURE SEULE, sans shell (listes d'arguments) ;
- toute commande arbitraire passe par `run_command`, qui exige une confirmation
  explicite de l'utilisateur dans l'interface avant exécution ;
- les applications lançables sont une liste blanche fixe.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable

# Outils exposés à Claude par le serveur MCP (doit correspondre à mcp_server.py)
TOOL_NAMES = [
    "get_system_status", "get_network_info", "security_check", "open_application", "run_command",
    "hopos_status", "mission_info", "leak_test", "add_host_note", "set_mode", "update_status",
]

HOPOS = "/usr/local/bin/hopos"


def hopos(*args: str, timeout: int = 20) -> str:
    """Appelle la console hopOS (sans shell) et renvoie sa sortie."""
    if not Path(HOPOS).exists():
        return "Console hopos absente."
    proc = _run([HOPOS, *args], timeout=timeout)
    return proc

MAX_OUTPUT = 6000
CMD_TIMEOUT = 90

# Callback de confirmation : (commande, raison, risque) -> bool
ConfirmFn = Callable[[str, str, str], bool]


def confirm_graphical(command: str, reason: str, risk: str) -> bool:
    """Demande confirmation via une boîte de dialogue (zenity, sans balisage Pango).

    Sans affichage graphique, la commande est refusée par sécurité.
    """
    if not shutil.which("zenity") or not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    text = (
        f"hopAI souhaite exécuter une commande (risque : {risk}).\n\n"
        f"{reason}\n\n$ {command}\n\nVérifiez la commande avant d'accepter."
    )
    try:
        proc = subprocess.run(
            ["zenity", "--question", "--no-markup", "--default-cancel", "--width=560",
             "--title=hopAI — confirmation requise", "--icon=dialog-warning",
             "--ok-label=Exécuter", "--cancel-label=Refuser", f"--text={text}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=300, check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0


def _run(args: list[str], timeout: int = 10) -> str:
    """Exécute une commande sans shell et renvoie stdout (ou l'erreur)."""
    if not shutil.which(args[0]):
        return f"({args[0]} indisponible)"
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL, check=False,
        )
    except subprocess.TimeoutExpired:
        return "(délai dépassé)"
    out = (proc.stdout or proc.stderr or "").strip()
    return out[:MAX_OUTPUT]


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


# --------------------------------------------------------------------- outils


def get_system_status() -> str:
    mem = {}
    for line in _read("/proc/meminfo").splitlines():
        key, _, val = line.partition(":")
        mem[key] = int(val.split()[0]) if val.split() else 0
    total = mem.get("MemTotal", 0) / 1048576
    avail = mem.get("MemAvailable", 0) / 1048576
    disk = shutil.disk_usage("/")
    up = float((_read("/proc/uptime") or "0").split()[0])
    load = os.getloadavg()

    battery = ""
    for bat in Path("/sys/class/power_supply").glob("BAT*"):
        cap = _read(str(bat / "capacity"))
        status = _read(str(bat / "status"))
        if cap:
            battery = f"Batterie : {cap}% ({status})"

    temps = []
    for zone in Path("/sys/class/thermal").glob("thermal_zone*"):
        raw = _read(str(zone / "temp"))
        if raw.isdigit():
            temps.append(int(raw) / 1000)

    lines = [
        f"Hôte : {platform.node()} — noyau {platform.release()}",
        f"Allumé depuis : {int(up // 3600)} h {int(up % 3600 // 60)} min",
        f"Charge CPU (1/5/15 min) : {load[0]:.2f} / {load[1]:.2f} / {load[2]:.2f} sur {os.cpu_count()} cœurs",
        f"Mémoire : {total - avail:.1f} Go utilisés sur {total:.1f} Go",
        f"Disque / : {disk.used / 1e9:.0f} Go utilisés sur {disk.total / 1e9:.0f} Go ({disk.free / 1e9:.0f} Go libres)",
    ]
    if temps:
        lines.append(f"Température max : {max(temps):.0f} °C")
    if battery:
        lines.append(battery)
    return "\n".join(lines)


def get_network_info() -> str:
    dns = [
        line.split()[1] for line in _read("/etc/resolv.conf").splitlines()
        if line.startswith("nameserver") and len(line.split()) > 1
    ]
    return "\n".join([
        "== Interfaces ==", _run(["ip", "-brief", "address"]),
        "== Route par défaut ==", _run(["ip", "route", "show", "default"]),
        "== DNS ==", ", ".join(dns) or "(aucun)",
        "== Wi-Fi ==", _run(["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,SECURITY", "dev", "wifi"]),
        "== Ports en écoute (TCP/UDP) ==", _run(["ss", "-tulnH"]),
    ])


def security_check() -> str:
    def active(unit: str) -> str:
        return _run(["systemctl", "is-active", unit]) or "inconnu"

    upgradable = _run(["apt", "list", "--upgradable"], timeout=30)
    n_upg = sum(1 for line in upgradable.splitlines() if "/" in line)
    listening = [l for l in _run(["ss", "-tlnH"]).splitlines() if l.strip()]
    exposed = [l for l in listening if not any(h in l for h in ("127.0.0.1", "[::1]", "127.0.0.53"))]

    return "\n".join([
        f"Pare-feu UFW : {active('ufw')}",
        f"AppArmor : {_run(['aa-enabled']) or 'inconnu'}",
        f"Serveur SSH : {active('ssh')}",
        f"Mises à jour automatiques : {active('unattended-upgrades')}",
        f"Paquets à mettre à jour : {n_upg}",
        f"Ports TCP en écoute : {len(listening)} dont {len(exposed)} exposés hors localhost",
        *(f"  - {l}" for l in exposed[:15]),
        "== Dernières connexions ==",
        _run(["last", "-n", "5", "-w"]) if shutil.which("last") else _run(["wtmpdb", "last", "-n", "5"]),
    ])


APPS: dict[str, list[str]] = {
    "navigateur": ["google-chrome-stable"],
    "terminal": ["hopos-terminal"],
    "fichiers": ["nautilus", "--new-window"],
    "editeur": ["gnome-text-editor"],
    "parametres": ["gnome-control-center"],
    "moniteur_systeme": ["gnome-system-monitor"],
    "pare_feu": ["gufw"],
    "wireshark": ["wireshark"],
    "burpsuite": ["burpsuite"],
    "zenmap": ["zenmap"],
    "metasploit": ["hopos-terminal", "--titre", "Metasploit", "--", "msfconsole"],
    "claude_code": ["hopos-terminal", "--titre", "Claude Code", "--", "/usr/local/bin/hopos-claude"],
}


def open_application(app: str) -> str:
    cmd = APPS.get(app)
    if cmd is None:
        return f"Application inconnue : {app}"
    if not shutil.which(cmd[0]):
        return f"{app} n'est pas installé."
    subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)
    return f"{app} lancé."


def run_command(command: str, reason: str, risk: str, confirm: ConfirmFn) -> str:
    command = command.strip()
    if not command or len(command) > 2000 or "\x00" in command:
        return "Commande refusée : vide, trop longue ou invalide."
    if risk not in {"faible", "moyen", "eleve"}:
        risk = "eleve"

    # Garde-fou mission : cibles hors périmètre ou hors fenêtre autorisée → refus
    if Path(HOPOS).exists():
        import shlex
        try:
            argv = shlex.split(command)
        except ValueError:
            argv = command.split()
        chk = subprocess.run([HOPOS, "--json", "scope", "--", *argv], capture_output=True, text=True,
                             timeout=15, stdin=subprocess.DEVNULL, check=False)
        if chk.returncode == 3:
            return ("REFUS — hors du périmètre ou de la fenêtre de la mission active : "
                    + chk.stdout.strip()[:500] + " Ne propose pas de contournement.")

    if not confirm(command, reason, risk):
        return "L'utilisateur a REFUSÉ l'exécution. Ne réessaie pas sans nouvelle demande."

    # Les commandes nécessitant un mot de passe ou interactives s'ouvrent dans un terminal visible.
    interactive = any(tok in command.split() for tok in ("sudo", "su", "msfconsole", "ssh", "passwd"))
    if interactive:
        script = f'{command}\necho; read -rp "Terminé — Entrée pour fermer." _'
        subprocess.Popen(
            ["hopos-terminal", "--titre", "hopAI — commande", "--", "bash", "-c", script],
            stdin=subprocess.DEVNULL, start_new_session=True,
        )
        return "Commande lancée dans un terminal visible (sortie non capturée)."

    start = time.monotonic()
    try:
        proc = subprocess.run(
            ["bash", "-c", command], capture_output=True, text=True,
            timeout=CMD_TIMEOUT, stdin=subprocess.DEVNULL, check=False,
            cwd=str(Path.home()),
        )
    except subprocess.TimeoutExpired:
        return f"Délai de {CMD_TIMEOUT} s dépassé : commande interrompue."
    out = (proc.stdout + ("\n[stderr]\n" + proc.stderr if proc.stderr else "")).strip()
    if len(out) > MAX_OUTPUT:
        out = out[:MAX_OUTPUT] + "\n…(sortie tronquée)"
    return f"Code retour {proc.returncode} en {time.monotonic() - start:.1f} s\n{out}"

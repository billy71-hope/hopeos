"""Serveur MCP (stdio) exposant les outils locaux de hopAI à Claude Code.

Lancé par Claude Code via `hopai --mcp`. Les outils d'information sont en lecture
seule ; `run_command` exige une confirmation graphique explicite à chaque appel.
"""

from __future__ import annotations

from typing import Literal

from mcp.server.mcpserver import MCPServer

from . import tools

server = MCPServer(
    name="hopai",
    instructions=(
        "Outils locaux du poste hopOS. Les outils d'information sont en lecture seule. "
        "run_command affiche la commande à l'utilisateur, qui doit l'approuver."
    ),
)

AppName = Literal[
    "navigateur", "terminal", "fichiers", "editeur", "parametres", "moniteur_systeme",
    "pare_feu", "wireshark", "burpsuite", "zenmap", "metasploit", "claude_code",
]


@server.tool()
def get_system_status() -> str:
    """État de la machine : CPU, mémoire, disque, température, batterie, uptime. Lecture seule."""
    return tools.get_system_status()


@server.tool()
def get_network_info() -> str:
    """Interfaces réseau, adresses IP, passerelle, DNS, Wi-Fi et ports en écoute. Lecture seule."""
    return tools.get_network_info()


@server.tool()
def security_check() -> str:
    """Audit rapide du poste : pare-feu, AppArmor, SSH, mises à jour, ports exposés, connexions. Lecture seule."""
    return tools.security_check()


@server.tool()
def open_application(app: AppName) -> str:
    """Ouvre une application de la liste autorisée."""
    return tools.open_application(app)


@server.tool()
def run_command(command: str, reason: str, risk: Literal["faible", "moyen", "eleve"]) -> str:
    """Propose une commande bash ; elle ne s'exécute qu'après approbation de l'utilisateur.

    Uniquement sur des systèmes appartenant à l'utilisateur ou couverts par une
    autorisation explicite. Les commandes avec sudo s'ouvrent dans un terminal
    visible et leur sortie n'est pas renvoyée. En cas de refus, ne pas insister.
    """
    return tools.run_command(command, reason, risk, tools.confirm_graphical)


@server.tool()
def hopos_status() -> str:
    """État de protection hopOS : pare-feu, coupe-circuit, OpenSnitch, USBGuard, AIDE, antivirus,
    coffres ouverts, profil réseau et mode. Lecture seule."""
    return tools.hopos("status") + "\n" + tools.hopos("profile", "status")


@server.tool()
def mission_info() -> str:
    """Mission active : client, périmètre autorisé, fenêtre horaire, nombre de notes, preuves,
    scans et identifiants (jamais les secrets). Lecture seule."""
    return tools.hopos("mission", "status") + "\nHôtes notés :\n" + tools.hopos("note")


@server.tool()
def leak_test() -> str:
    """Contrôle anti-fuite : route, coupe-circuit, DNS, IPv6, MAC, nom d'hôte DHCP, TCP, WebRTC. Lecture seule."""
    return tools.hopos("leaktest")


@server.tool()
def add_host_note(host: str, note: str) -> str:
    """Ajoute une note horodatée sur un hôte dans le coffre chiffré de la mission active
    (ex. port ouvert, vulnérabilité trouvée). Ne jamais y mettre de mot de passe."""
    if len(note) > 1000:
        return "Note trop longue (1000 caractères max)."
    if host.startswith("-") or note.startswith("-"):
        return "Hôte ou note invalide."
    return tools.hopos("note", host, note)


@server.tool()
def set_mode(mode: Literal["calme", "mission", "alerte"]) -> str:
    """Change l'ambiance visuelle du poste : calme (cyan), mission (orange), alerte (rouge)."""
    return tools.hopos("mode", mode)


@server.tool()
def update_status() -> str:
    """Mises à jour disponibles (paquets Kali, sécurité, outils hors dépôts) et date de la
    dernière mise à jour. Lecture seule. Pour mettre à jour, proposer via run_command :
    « sudo hopos update » (un terminal visible s'ouvre)."""
    return tools.hopos("update", "--check", timeout=120)


def main() -> None:
    server.run("stdio")


if __name__ == "__main__":
    main()

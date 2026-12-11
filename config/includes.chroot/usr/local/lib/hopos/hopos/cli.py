"""hopos — console unique de hopOS. `hopos --help` ou `hopos <commande> --help`."""

from __future__ import annotations

import argparse
import sys

from .common import HoposError


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hopos", description="Console hopOS : sécurité, anonymat, missions, apparence.")
    p.add_argument("--json", action="store_true", help="sortie JSON (utilisée par hopAI)")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="commande")

    def add(name, help_):
        return sub.add_parser(name, help=help_)

    # Sécurité
    s = add("status", "état de sécurité global")
    s = add("panic", "bouton panique (Super+Maj+Échap)")
    s.add_argument("--poweroff", action="store_true", help="éteint aussi le PC (efface les clés LUKS)")
    s.add_argument("--restore", action="store_true", help="rétablit le réseau après une panique")
    s = add("killswitch", "coupe-circuit VPN/Tor (sudo)")
    s.add_argument("action", choices=["on", "off", "block", "status"])
    s.add_argument("--endpoint", action="append", default=[], help="serveur VPN hôte:port[/udp|tcp]")
    s.add_argument("--tor", action="store_true")
    s.add_argument("--lan", action="store_true", help="autorise le réseau local")
    s = add("vault", "coffres chiffrés")
    s.add_argument("action", choices=["create", "open", "close", "list", "destroy"])
    s.add_argument("name", nargs="?")
    s.add_argument("--yes", action="store_true")
    s = add("usb", "périphériques USB (USBGuard)")
    s.add_argument("action", choices=["list", "allow", "block"])
    s.add_argument("id", nargs="?")
    add("av-watch", "antivirus temps réel (service)")
    s = add("journal", "journal infalsifiable")
    s.add_argument("action", choices=["verify", "show", "add"])
    s.add_argument("text", nargs="?")
    add("fss-setup", "scellement du journal système (sudo)")
    s = add("proximity", "verrouillage par éloignement du téléphone")
    s.add_argument("action", choices=["enable", "disable", "status", "watch"])
    s.add_argument("mac", nargs="?")
    # OPSEC
    s = add("profile", "profil réseau client|maison|public (sudo)")
    s.add_argument("name", choices=["client", "maison", "public", "status"])
    s.add_argument("--endpoint", action="append", default=[])
    s = add("disguise", "déguisement d'empreinte réseau (sudo)")
    s.add_argument("kind", choices=["windows", "imprimante", "iphone", "linux"])
    s = add("dns", "DNS chiffré ou local (sudo)")
    s.add_argument("mode", choices=["chiffre", "local"])
    s = add("browser", "navigateur jetable")
    s.add_argument("--tor", action="store_true")
    s = add("clean", "supprime les métadonnées de fichiers")
    s.add_argument("files", nargs="+")
    s = add("rotate", "rotation MAC + nom d'hôte (sudo)")
    s.add_argument("action", choices=["now", "enable", "disable"])
    s.add_argument("interval", nargs="?", default="2h")
    add("portal", "connexion à un portail captif sans fuite")
    add("leaktest", "contrôle anti-fuite IP/DNS/WebRTC/MAC")
    # Missions
    s = add("mission", "missions de pentest")
    s.add_argument("action", choices=["new", "open", "close", "status", "list"])
    s.add_argument("name", nargs="?")
    s.add_argument("--client", default="")
    s.add_argument("--scope", default="", help="CIDR et domaines, séparés par des virgules")
    s.add_argument("--start", default="")
    s.add_argument("--end", default="")
    s = add("note", "notes chiffrées par hôte")
    s.add_argument("host", nargs="?")
    s.add_argument("text", nargs="?")
    s = add("evidence", "capture de preuve annotée (Super+Impr)")
    s.add_argument("caption", nargs="?", default="")
    s.add_argument("--full", action="store_true")
    s = add("map", "cartographie réseau depuis nmap XML")
    s.add_argument("files", nargs="*")
    s = add("lab", "labo d'entraînement Docker (sudo)")
    s.add_argument("action", choices=["start", "stop", "status"])
    s.add_argument("name", nargs="?")
    s = add("checklist", "méthodologies web|ad|wifi|mobile|osint")
    s.add_argument("kind")
    s = add("creds", "coffre d'identifiants de mission")
    s.add_argument("action", choices=["add", "list", "show", "copy"])
    s.add_argument("id", nargs="?")
    s.add_argument("--host")
    s.add_argument("--user")
    s.add_argument("--service")
    s = add("schedule", "planifie un scan dans la fenêtre autorisée")
    s.add_argument("--at", required=True)
    s.add_argument("argv", nargs=argparse.REMAINDER)
    s = add("scope", "vérifie qu'une commande respecte le périmètre")
    s.add_argument("argv", nargs=argparse.REMAINDER)
    s = add("run-guarded", argparse.SUPPRESS)
    s.add_argument("argv", nargs=argparse.REMAINDER)
    # VPN
    s = add("vpn", "VPN WireGuard / OpenVPN : list, import, up, down, delete, auto on|off")
    s.add_argument("action", choices=["list", "status", "import", "up", "down", "delete", "auto"])
    s.add_argument("name", nargs="?", help="nom du VPN (ou on|off pour auto)")
    s.add_argument("--file", dest="source", help="import : fichier .conf / .ovpn, ou « - » (entrée standard)")
    s.add_argument("--name", dest="vpn_name", help="import : nom à donner au VPN")
    s.add_argument("--type", dest="vpn_type", choices=["wireguard", "openvpn"])
    # Mises à jour
    s = add("update", "met à jour tout hopOS (sudo) ; --check : voir ce qui est disponible")
    s.add_argument("--check", action="store_true", help="lecture seule, sans sudo")
    s.add_argument("--force", action="store_true", help="même en profil client / mission")
    s.add_argument("--skip-aide", action="store_true", help="sans contrôle d'intégrité préalable")
    # Apparence
    s = add("mode", "thème calme|mission|alerte")
    s.add_argument("mode", choices=["calme", "mission", "alerte"])
    s = add("present", "mode présentation on|off")
    s.add_argument("state", choices=["on", "off"])
    s = add("sound", "joue un son d'interface")
    s.add_argument("name")
    add("hud", argparse.SUPPRESS)
    add("prompt", argparse.SUPPRESS)
    return p


def _rest(argv: list[str]) -> list[str]:
    return argv[1:] if argv and argv[0] == "--" else argv


def dispatch(a: argparse.Namespace) -> int:
    from . import look, mission, opsec, security
    from .common import sound

    j = a.json
    c = a.cmd
    if c == "status":
        return security.security_status(j)
    if c == "panic":
        return security.panic_restore() if a.restore else security.panic(a.poweroff)
    if c == "killswitch":
        return security.killswitch(a.action, a.endpoint, a.tor, a.lan, j)
    if c == "vault":
        if a.action == "list":
            rows = security.vault_list()
            if j:
                import json
                print(json.dumps(rows, ensure_ascii=False))
            else:
                for r in rows:
                    print(f"{r['nom']:<24} {'ouvert' if r['ouvert'] else 'chiffré'}")
            return 0
        if not a.name:
            raise HoposError("Nom du coffre requis.")
        return {"create": security.vault_create, "open": security.vault_open,
                "close": security.vault_close}.get(a.action, lambda n: security.vault_destroy(n, a.yes))(a.name)
    if c == "usb":
        return security.usb(a.action, a.id, j)
    if c == "av-watch":
        return security.av_watch()
    if c == "journal":
        return security.journal_cmd(a.action, a.text, j)
    if c == "fss-setup":
        return security.fss_setup()
    if c == "proximity":
        return security.proximity_watch(a.mac or "") if a.action == "watch" else security.proximity(a.action, a.mac)
    if c == "profile":
        return opsec.profile(a.name, a.endpoint, j)
    if c == "disguise":
        return opsec.disguise(a.kind)
    if c == "dns":
        return opsec.dns(a.mode)
    if c == "browser":
        return opsec.browser(a.tor)
    if c == "clean":
        return opsec.clean(a.files)
    if c == "rotate":
        return opsec.rotate(a.action, a.interval)
    if c == "portal":
        return opsec.portal()
    if c == "leaktest":
        return opsec.leaktest(j)
    if c == "mission":
        if a.action == "new":
            if not (a.name and a.scope and a.start and a.end):
                raise HoposError("hopos mission new <nom> --client X --scope 10.0.0.0/24,cible.fr "
                                "--start 'AAAA-MM-JJ HH:MM' --end 'AAAA-MM-JJ HH:MM'")
            return mission.mission_new(a.name, a.client, a.scope, a.start, a.end)
        if a.action == "open":
            if not a.name:
                raise HoposError("Nom de mission requis.")
            return mission.mission_open(a.name)
        return {"close": mission.mission_close, "list": mission.mission_list}.get(
            a.action, lambda: mission.mission_status(j))()
    if c == "note":
        return mission.notes_list(j) if not a.host else mission.note(a.host, a.text)
    if c == "evidence":
        return mission.evidence(a.caption, a.full)
    if c == "map":
        return mission.network_map(a.files)
    if c == "lab":
        return mission.lab(a.action, a.name)
    if c == "checklist":
        return mission.checklist(a.kind)
    if c == "creds":
        return mission.creds(a.action, a.id, a.host, a.user, a.service, j)
    if c == "schedule":
        return mission.schedule(a.at, _rest(a.argv))
    if c == "scope":
        return mission.scope_check(_rest(a.argv), j)
    if c == "run-guarded":
        return mission.run_guarded(_rest(a.argv))
    if c == "vpn":
        from . import vpn
        return vpn.dispatch(a.action, a.vpn_name or a.name, a.source, a.vpn_type, j)
    if c == "update":
        from . import update
        return update.check(j) if a.check else update.update(a.force, a.skip_aide)
    if c == "mode":
        return look.set_mode(a.mode)
    if c == "present":
        return look.presentation(a.state)
    if c == "sound":
        sound(a.name)
        return 0
    if c == "hud":
        return look.hud()
    if c == "prompt":
        return look.prompt_info()
    return 1


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return dispatch(args)
    except HoposError as exc:
        print(f"✘ {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130

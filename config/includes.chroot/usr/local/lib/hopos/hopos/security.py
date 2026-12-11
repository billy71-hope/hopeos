"""Sécurité du poste : panique, coupe-circuit VPN, coffres, USB, antivirus, journal, proximité."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from .common import (HoposError, chown_to_user, config_dir, data_dir, emit, ensure_private_dir,
                     get_system_state, journal, journal_verify, missions_dir, need_root,
                     notify, real_user, run, run_as_user, set_system_state, sound, spawn,
                     valid_name, which, SYS_LOG_DIR)

PANIC_HELPER = "/usr/local/sbin/hopos-panic-root"


# ===================================================================== 13
def panic(poweroff: bool = False) -> int:
    """Bouton panique : écran verrouillé, réseau coupé, coffres fermés, clés effacées."""
    sound("panic")
    from .look import set_mode  # import local : évite un cycle

    set_mode("alerte", quiet=True)
    done: list[str] = []
    # 1. Presse-papiers
    if which("xclip"):
        for sel in ("clipboard", "primary"):
            run(["xclip", "-selection", sel, "-i", "/dev/null"], timeout=3)
        done.append("presse-papiers vidé")
    # 2. Coffres de mission
    closed = close_all_vaults()
    done.append(f"{closed} coffre(s) fermé(s)")
    # 3. Clés en mémoire des agents
    if which("ssh-add"):
        run(["ssh-add", "-D"], timeout=5)
    if which("gpgconf"):
        run(["gpgconf", "--kill", "all"], timeout=5)
    done.append("agents SSH/GPG purgés")
    # 4. Côté système (réseau, radio, cache, verrouillage) via l'assistant root dédié
    helper = run(["sudo", "-n", PANIC_HELPER, "poweroff" if poweroff else "cut"], timeout=30)
    done.append("réseau coupé" if helper.returncode == 0 else "réseau : ÉCHEC (sudo)")
    # 5. Verrouillage de l'écran
    for locker in (["xflock4"], ["loginctl", "lock-session"]):
        if which(locker[0]):
            spawn(locker)
            break
    journal("panic", ", ".join(done))
    print("PANIQUE : " + " · ".join(done))
    print("Pour rétablir le réseau : hopos panic --restore")
    return 0


def panic_restore() -> int:
    helper = run(["sudo", "-n", PANIC_HELPER, "restore"], timeout=30)
    from .look import set_mode

    set_mode("calme", quiet=True)
    journal("panic-restore", f"code {helper.returncode}")
    print("Réseau rétabli." if helper.returncode == 0 else f"Échec : {helper.stderr.strip()}")
    return helper.returncode


# ===================================================================== 14
KS_TABLE = "hopos_killswitch"


def _vpn_endpoints() -> list[tuple[str, int, str]]:
    """Points d'accès des VPN détectés (WireGuard actif, connexions VPN NetworkManager)."""
    found: list[tuple[str, int, str]] = []
    wg = run(["wg", "show", "all", "endpoints"], timeout=5)
    for line in wg.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] != "(none)":
            host, _, port = parts[2].rpartition(":")
            found.append((host.strip("[]"), int(port), "udp"))
    cons = run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"], timeout=5)
    for line in cons.stdout.splitlines():
        name, _, ctype = line.rpartition(":")
        if ctype != "vpn":
            continue
        data = run(["nmcli", "-g", "vpn.data", "connection", "show", name], timeout=5).stdout
        m = re.search(r"remote\s*=\s*([^,\s]+)", data)
        if m:
            host, _, port = m.group(1).partition(":")
            proto = "tcp" if "proto-tcp = yes" in data else "udp"
            found.append((host, int(port or 1194), proto))
    return found


def _parse_endpoint(spec: str) -> tuple[str, int, str]:
    m = re.fullmatch(r"\[?([^\]\s]+?)\]?:(\d{1,5})(?:/(udp|tcp))?", spec.strip())
    if not m:
        raise HoposError(f"Point d'accès invalide : {spec!r} (format hôte:port[/udp|tcp])")
    port = int(m.group(2))
    if not 0 < port < 65536:
        raise HoposError(f"Port invalide : {port}")
    return m.group(1), port, m.group(3) or "udp"


def _resolve(host: str) -> list[str]:
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise HoposError(f"Impossible de résoudre {host} : {exc}") from exc
    return sorted({str(ipaddress.ip_address(i[4][0])) for i in infos})


def killswitch(action: str, endpoints: list[str], tor: bool, lan: bool, as_json: bool) -> int:
    if action == "status":
        active = run(["nft", "list", "table", "inet", KS_TABLE], timeout=5).returncode == 0
        emit({"coupe-circuit": "ACTIF" if active else "inactif",
              "mode": get_system_state("killswitch") or "-"}, as_json)
        return 0
    need_root(f"hopos killswitch {action}")
    if action == "off":
        run(["nft", "delete", "table", "inet", KS_TABLE], timeout=5)
        set_system_state("killswitch", "")
        journal("killswitch-off")
        print("Coupe-circuit désactivé : le trafic hors VPN est de nouveau autorisé.")
        return 0

    eps = [_parse_endpoint(e) for e in endpoints] or _vpn_endpoints()
    if not eps and not tor and action != "block":
        raise HoposError("Aucun VPN détecté. Indiquez --endpoint hôte:port[/udp|tcp] ou --tor.")
    rules = [
        f"table inet {KS_TABLE} {{",
        "  chain output {",
        "    type filter hook output priority -10; policy drop;",
        '    oifname "lo" accept',
    ]
    if action != "block":
        rules += ['    oifname "tun*" accept', '    oifname "wg*" accept',
                  '    oifname "ppp*" accept',
                  "    udp sport 68 udp dport 67 accept",           # renouvellement DHCP
                  "    ip6 daddr fe80::/10 accept",                  # voisinage IPv6 local
                  "    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept"]
        for host, port, proto in eps:
            for ip in _resolve(host):
                fam = "ip6" if ":" in ip else "ip"
                rules.append(f"    {fam} daddr {ip} {proto} dport {port} accept")
        if tor:
            rules.append('    meta skuid "debian-tor" accept')
        if lan:
            rules.append("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept")
    rules += ['    counter log prefix "hopos-killswitch " limit rate 5/minute drop', "  }", "}"]
    run(["nft", "delete", "table", "inet", KS_TABLE], timeout=5)
    res = run(["nft", "-f", "-"], input="\n".join(rules) + "\n", timeout=10)
    if res.returncode != 0:
        raise HoposError(f"nftables a refusé les règles : {res.stderr.strip()[:300]}")
    mode = "blocage total" if action == "block" else ("Tor" if tor else "VPN")
    set_system_state("killswitch", mode)
    journal("killswitch-on", mode)
    print(f"Coupe-circuit ACTIF ({mode}) : tout trafic hors tunnel est bloqué.")
    for host, port, proto in eps:
        print(f"  autorisé vers le serveur VPN {host}:{port}/{proto}")
    return 0


# ===================================================================== 16
def _vault_paths(name: str) -> tuple[Path, Path]:
    valid_name(name, "Nom de coffre")
    base = missions_dir()
    return base / ".coffres" / name, base / name


def _passfile_args() -> list[str]:
    """Sans terminal (interface graphique), le mot de passe est demandé par une fenêtre."""
    if sys.stdin.isatty():
        return []
    if which("zenity"):
        return ["-extpass", "zenity --password --title=Coffre_hopOS"]
    raise HoposError("Aucun terminal ni zenity pour saisir le mot de passe du coffre.")


def vault_is_open(name: str) -> bool:
    _, mnt = _vault_paths(name)
    return os.path.ismount(mnt)


def vault_create(name: str) -> int:
    cipher, mnt = _vault_paths(name)
    if cipher.exists():
        raise HoposError(f"Le coffre {name} existe déjà.")
    if not which("gocryptfs"):
        raise HoposError("gocryptfs n'est pas installé.")
    ensure_private_dir(cipher)
    ensure_private_dir(mnt)
    print(f"Création du coffre chiffré « {name} » (AES-256-GCM). Choisissez un mot de passe fort.")
    res = os.spawnvp(os.P_WAIT, "gocryptfs", ["gocryptfs", "-init", "-q", *_passfile_args(), str(cipher)])
    if res != 0:
        shutil.rmtree(cipher, ignore_errors=True)
        raise HoposError("Création annulée.")
    journal("vault-create", name)
    return vault_open(name)


def vault_open(name: str) -> int:
    cipher, mnt = _vault_paths(name)
    if not (cipher / "gocryptfs.conf").exists():
        raise HoposError(f"Coffre inconnu : {name}")
    if os.path.ismount(mnt):
        print(f"Coffre {name} déjà ouvert : {mnt}")
        return 0
    ensure_private_dir(mnt)
    # -idle : refermé automatiquement après 60 min d'inactivité
    res = os.spawnvp(os.P_WAIT, "gocryptfs",
                     ["gocryptfs", "-q", "-idle", "60m", *_passfile_args(), str(cipher), str(mnt)])
    if res != 0:
        raise HoposError("Ouverture refusée (mot de passe incorrect ?).")
    journal("vault-open", name)
    print(f"Coffre {name} ouvert : {mnt} (fermeture auto après 60 min d'inactivité)")
    return 0


def vault_close(name: str) -> int:
    _, mnt = _vault_paths(name)
    if not os.path.ismount(mnt):
        print(f"Coffre {name} déjà fermé.")
        return 0
    fus = "fusermount3" if which("fusermount3") else "fusermount"
    res = run([fus, "-u", str(mnt)], timeout=15)
    if res.returncode != 0:
        res = run([fus, "-uz", str(mnt)], timeout=15)  # détachement différé si fichier ouvert
    journal("vault-close", name)
    print(f"Coffre {name} fermé." if res.returncode == 0 else f"Échec : {res.stderr.strip()}")
    return res.returncode


def vault_list() -> list[dict]:
    base = missions_dir() / ".coffres"
    if not base.is_dir():
        return []
    return [{"nom": p.name, "ouvert": vault_is_open(p.name)}
            for p in sorted(base.iterdir()) if (p / "gocryptfs.conf").exists()]


def close_all_vaults() -> int:
    n = 0
    for v in vault_list():
        if v["ouvert"]:
            vault_close(v["nom"])
            n += 1
    return n


def vault_destroy(name: str, yes: bool) -> int:
    """Destruction cryptographique : la clé maîtresse (gocryptfs.conf) est écrasée,
    ce qui rend le contenu chiffré définitivement illisible, puis tout est supprimé."""
    cipher, mnt = _vault_paths(name)
    if not cipher.exists():
        raise HoposError(f"Coffre inconnu : {name}")
    if not yes:
        typed = input(f"Destruction DÉFINITIVE du coffre « {name} ». Retapez son nom : ").strip()
        if typed != name:
            raise HoposError("Destruction annulée.")
    vault_close(name)
    for keyfile in [cipher / "gocryptfs.conf", *cipher.rglob("gocryptfs.diriv")]:
        try:
            size = max(keyfile.stat().st_size, 4096)
            with keyfile.open("r+b") as fh:
                for _ in range(3):
                    fh.seek(0)
                    fh.write(secrets.token_bytes(size))
                    fh.flush()
                    os.fsync(fh.fileno())
        except OSError:
            pass
    shutil.rmtree(cipher, ignore_errors=True)
    try:
        mnt.rmdir()
    except OSError:
        pass
    journal("vault-destroy", name)
    print(f"Coffre {name} détruit (clé maîtresse écrasée, données irrécupérables).")
    return 0


# ===================================================================== 17
def usb(action: str, device_id: str | None, as_json: bool) -> int:
    if not which("usbguard"):
        raise HoposError("USBGuard n'est pas installé.")
    if action == "list":
        res = run(["usbguard", "list-devices"], timeout=10)
        if res.returncode != 0:
            raise HoposError(res.stderr.strip() or "USBGuard inactif.")
        rows = []
        for line in res.stdout.splitlines():
            m = re.match(r"(\d+): (allow|block|reject) id (\S+) .*?name \"([^\"]*)\"", line)
            if m:
                rows.append({"id": m.group(1), "état": m.group(2), "usb": m.group(3), "nom": m.group(4)})
        if as_json:
            emit(rows, True)
        else:
            for r in rows:
                flag = "✔" if r["état"] == "allow" else "⛔"
                print(f"{flag} {r['id']:>3}  {r['usb']}  {r['nom']}")
        return 0
    if not device_id or not device_id.isdigit():
        raise HoposError("Indiquez le numéro du périphérique (voir « hopos usb list »).")
    verb = {"allow": "allow-device", "block": "block-device"}[action]
    args = ["usbguard", verb, device_id]
    if action == "allow":
        args.append("-p")  # règle permanente
    res = run(args, timeout=10)
    journal(f"usb-{action}", device_id)
    print("Fait." if res.returncode == 0 else f"Échec : {res.stderr.strip()}")
    return res.returncode


# ===================================================================== 20
QUARANTINE_NAME = "quarantaine"


def av_watch() -> int:
    """Surveille Téléchargements et les supports amovibles ; analyse ClamAV par lots."""
    if not (which("inotifywait") and which("clamscan")):
        raise HoposError("inotify-tools et clamav sont requis.")
    from .look import set_mode

    quarantine = ensure_private_dir(data_dir() / QUARANTINE_NAME)
    dl = run(["xdg-user-dir", "DOWNLOAD"], timeout=5).stdout.strip() or str(Path.home() / "Downloads")
    watch = [d for d in {dl, str(Path.home() / "Downloads")} if os.path.isdir(d)]
    pending: set[str] = set()
    lock = threading.Lock()

    def reader() -> None:
        proc = subprocess.Popen(
            ["inotifywait", "-m", "-r", "-q", "-e", "close_write,moved_to", "--format", "%w%f", *watch],
            stdout=subprocess.PIPE, text=True)
        for line in proc.stdout:
            with lock:
                pending.add(line.rstrip("\n"))

    if watch:
        threading.Thread(target=reader, daemon=True).start()
    media_root = Path("/media") / real_user().pw_name
    seen_mounts: set[str] = set()

    def scan(paths: list[str], label: str) -> None:
        paths = [p for p in paths if os.path.exists(p) and not p.endswith((".part", ".crdownload"))]
        if not paths:
            return
        res = run(["clamscan", "--no-summary", "--infected", "-r", "--max-filesize=200M",
                   f"--move={quarantine}", "--", *paths], timeout=3600)
        if res.returncode == 1:
            hits = [l for l in res.stdout.splitlines() if l.endswith("FOUND")]
            sound("alert")
            set_mode("alerte", quiet=True)
            notify("Menace détectée et mise en quarantaine", "\n".join(hits[:5]), "critical")
            journal("antivirus", f"{label}: " + " | ".join(hits[:20]))
        elif res.returncode == 2 and "database" in res.stderr.lower():
            notify("Antivirus", "Base de signatures absente : attendez la mise à jour (freshclam).")

    while True:
        time.sleep(5)
        with lock:
            batch, pending = list(pending), set()
        scan(batch, "téléchargement")
        if media_root.is_dir():
            mounts = {str(p) for p in media_root.iterdir() if os.path.ismount(p)}
            for m in sorted(mounts - seen_mounts):
                notify("Support amovible", f"Analyse antivirus de {Path(m).name}…")
                scan([m], "support amovible")
            seen_mounts = mounts


# ===================================================================== 24
def journal_cmd(action: str, text: str | None, as_json: bool) -> int:
    if action == "add":
        if not text:
            raise HoposError("Texte requis.")
        journal("note", text)
        print("Entrée ajoutée au journal scellé.")
        return 0
    results = {}
    paths = {"personnel": data_dir() / "journal.jsonl"}
    if os.access(SYS_LOG_DIR / "journal.jsonl", os.R_OK):
        paths["système"] = SYS_LOG_DIR / "journal.jsonl"
    ok_all = True
    for label, path in paths.items():
        ok, n, msg = journal_verify(path)
        ok_all &= ok
        results[label] = f"{'INTÈGRE' if ok else 'ALTÉRÉ'} — {n} entrée(s), {msg}"
    if action == "show":
        path = paths["personnel"]
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines()[-30:]:
                e = json.loads(line)
                print(f"{e['ts']}  {e['event']:<16} {e['detail']}")
        return 0
    emit(results, as_json)
    if not as_json:
        print("Journal système scellé (FSS) : sudo journalctl --verify --verify-key=<clé>")
    return 0 if ok_all else 2


def fss_setup() -> int:
    need_root("hopos fss-setup")
    Path("/var/log/journal").mkdir(exist_ok=True)
    run(["systemd-tmpfiles", "--create", "--prefix", "/var/log/journal"], timeout=20)
    run(["systemctl", "restart", "systemd-journald"], timeout=20)
    print("Génération des clés de scellement (Forward Secure Sealing)…")
    res = os.spawnvp(os.P_WAIT, "journalctl", ["journalctl", "--setup-keys", "--interval=15min"])
    if res == 0:
        journal("fss-setup")
        print("\nNotez la CLÉ DE VÉRIFICATION ci-dessus hors de ce PC (papier, téléphone).")
        print("Vérification : sudo journalctl --verify --verify-key=<clé>")
    return res


# ===================================================================== 23
MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")


def proximity(action: str, mac: str | None) -> int:
    if action == "status":
        res = run(["systemctl", "list-units", "--plain", "--no-legend", "hopos-proximity@*"], timeout=5)
        print(res.stdout.strip() or "Verrouillage de proximité inactif.")
        return 0
    need_root(f"hopos proximity {action}")
    if action == "disable":
        for line in run(["systemctl", "list-units", "--plain", "--no-legend", "hopos-proximity@*"]).stdout.splitlines():
            run(["systemctl", "disable", "--now", line.split()[0]], timeout=15)
        print("Verrouillage de proximité désactivé.")
        return 0
    mac = (mac or "").upper()
    if not MAC_RE.fullmatch(mac):
        raise HoposError("Adresse Bluetooth du téléphone invalide (format AA:BB:CC:DD:EE:FF).")
    run(["systemctl", "enable", "--now", "bluetooth.service"], timeout=20)
    unit = f"hopos-proximity@{mac.replace(':', '-')}.service"
    res = run(["systemctl", "enable", "--now", unit], timeout=20)
    journal("proximity-enable", mac)
    print("Verrouillage de proximité ACTIF : l'écran se verrouille quand le téléphone "
          "ne répond plus pendant ~20 s.\nAppairez d'abord le téléphone : bluetoothctl → pair " + mac)
    return res.returncode


def proximity_watch(mac: str) -> int:
    """Service root : sonde le téléphone (l2ping) ; absent 3 fois de suite → verrouillage."""
    mac = mac.upper().replace("-", ":")
    if not MAC_RE.fullmatch(mac):
        raise HoposError("Adresse invalide.")
    misses, locked = 0, False
    while True:
        alive = run(["l2ping", "-c", "1", "-t", "3", mac], timeout=8).returncode == 0
        misses = 0 if alive else misses + 1
        if misses >= 3 and not locked:
            run(["loginctl", "lock-sessions"], timeout=10)
            journal("proximity-lock", mac)
            locked = True
        if alive:
            locked = False
        time.sleep(5)


# ===================================================================== 18/19
def security_status(as_json: bool) -> int:
    def active(unit: str) -> str:
        return run(["systemctl", "is-active", unit], timeout=5).stdout.strip() or "inconnu"

    data = {
        "Pare-feu (ufw)": active("ufw"),
        "Coupe-circuit": "ACTIF" if run(["nft", "list", "table", "inet", KS_TABLE], timeout=5).returncode == 0 else "inactif",
        "Pare-feu applicatif (OpenSnitch)": active("opensnitch"),
        "USBGuard": active("usbguard"),
        "Intégrité AIDE": "base prête" if Path("/var/lib/aide/aide.db").exists() else "non initialisée",
        "Antivirus temps réel": run(["systemctl", "--user", "is-active", "hopos-av-watch"], timeout=5).stdout.strip() or "inconnu",
        "Code panique LUKS": "installé (sudo dpkg-reconfigure cryptsetup-nuke-password)"
        if Path("/usr/lib/cryptsetup-nuke-password").exists() else "absent",
        "Journal scellé": "FSS configuré" if Path("/var/log/journal").is_dir() else "volatile",
        "Coffres ouverts": ", ".join(v["nom"] for v in vault_list() if v["ouvert"]) or "aucun",
    }
    emit(data, as_json)
    return 0

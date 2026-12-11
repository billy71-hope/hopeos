"""Anonymat / OPSEC : profils réseau, déguisement d'empreinte, navigateur jetable,
métadonnées, DNS chiffré, rotation planifiée, portail captif, contrôle anti-fuite."""

from __future__ import annotations

import os
import re
import secrets
import shutil
import tempfile
from pathlib import Path

from .common import (HoposError, emit, get_profile, journal, need_root, run, set_system_state,
                     spawn, which)

DNS_CONF = Path("/etc/NetworkManager/conf.d/95-hopos-dns.conf")
DNSCRYPT_ADDR = "127.0.2.1"
STEALTH = "/usr/local/sbin/hopos-stealth"

# ===================================================================== 26
DISGUISES = {
    # nom : (TTL, préfixe nom d'hôte, OUI constructeur ou None = MAC aléatoire locale, classe DHCP)
    "windows": (128, "DESKTOP-", "8C:8C:AA", "MSFT 5.0"),
    "imprimante": (64, "HPLJ-", "3C:D9:2B", "Hewlett-Packard JetDirect"),
    "iphone": (64, "iPhone-", None, ""),
    "linux": (64, "debian-", None, ""),
}


def _random_mac(oui: str | None) -> str:
    if oui:
        return oui + ":" + ":".join(f"{secrets.randbelow(256):02X}" for _ in range(3))
    first = (secrets.randbelow(256) & 0xFC) | 0x02  # adresse locale, unicast (comme iOS)
    return ":".join([f"{first:02X}"] + [f"{secrets.randbelow(256):02X}" for _ in range(5)])


def _active_connections() -> list[tuple[str, str]]:
    out = run(["nmcli", "-t", "-f", "NAME,DEVICE,TYPE", "connection", "show", "--active"], timeout=10).stdout
    cons = []
    for line in out.splitlines():
        parts = line.rsplit(":", 2)
        if len(parts) == 3 and parts[2] in ("802-11-wireless", "802-3-ethernet"):
            cons.append((parts[0], parts[2]))
    return cons


def disguise(kind: str) -> int:
    need_root("hopos disguise")
    if kind not in DISGUISES:
        raise HoposError("Déguisements : " + ", ".join(DISGUISES))
    ttl, prefix, oui, vendor = DISGUISES[kind]
    suffix = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789") for _ in range(7))
    hostname = prefix + suffix
    run(["sysctl", "-q", "-w", f"net.ipv4.ip_default_ttl={ttl}", f"net.ipv6.conf.all.hop_limit={ttl}"])
    run([STEALTH, "sethost", hostname], timeout=10)
    for name, ctype in _active_connections():
        key = "802-11-wireless.cloned-mac-address" if ctype == "802-11-wireless" else "802-3-ethernet.cloned-mac-address"
        run(["nmcli", "connection", "modify", name, key, _random_mac(oui),
             "ipv4.dhcp-vendor-class-identifier", vendor,
             "ipv4.dhcp-send-hostname", "no", "ipv6.dhcp-send-hostname", "no"], timeout=10)
        run(["nmcli", "connection", "up", name], timeout=40)
    set_system_state("disguise", kind)
    journal("disguise", f"{kind} {hostname}")
    print(f"Déguisement « {kind} » : nom {hostname}, TTL {ttl}, MAC "
          f"{'constructeur ' + oui if oui else 'aléatoire'}, classe DHCP {vendor or 'aucune'}.")
    print("Limite : la pile TCP reste Linux — une détection d'OS active (nmap -O) peut la reconnaître.")
    return 0


# ===================================================================== 29
def dns(mode: str) -> int:
    need_root("hopos dns")
    if mode == "chiffre":
        DNS_CONF.write_text(f"# hopOS : DNS chiffré via dnscrypt-proxy\n[global-dns-domain-*]\nservers={DNSCRYPT_ADDR}\n")
        run(["systemctl", "enable", "--now", "dnscrypt-proxy.socket"], timeout=20)
    elif mode == "local":
        DNS_CONF.unlink(missing_ok=True)
    else:
        raise HoposError("Modes DNS : chiffre | local")
    run(["systemctl", "reload", "NetworkManager"], timeout=20)
    set_system_state("dns", mode)
    journal("dns", mode)
    print("DNS : " + ("chiffré (dnscrypt-proxy)" if mode == "chiffre" else "serveur du réseau local (mission / AD)"))
    return 0


# ===================================================================== 25
PROFILES = {
    "client": "Chez le client : furtif, déguisement Windows, DNS du réseau (AD), pas de coupe-circuit.",
    "maison": "Réseau de confiance : trafic normal, DNS chiffré.",
    "public": "Wi-Fi public : furtif, DNS chiffré, coupe-circuit VPN obligatoire.",
}


def profile(name: str, endpoints: list[str], as_json: bool) -> int:
    if name == "status":
        emit({"profil": get_profile(), "description": PROFILES.get(get_profile(), "-")}, as_json)
        return 0
    need_root("hopos profile")
    if name not in PROFILES:
        raise HoposError("Profils : " + ", ".join(PROFILES))
    from .security import killswitch

    if name == "client":
        run([STEALTH, "on"], timeout=120)
        dns("local")
        disguise("windows")
        killswitch("off", [], False, False, False)
    elif name == "maison":
        run([STEALTH, "off"], timeout=60)
        dns("chiffre")
        killswitch("off", [], False, False, False)
    else:
        run([STEALTH, "on"], timeout=120)
        dns("chiffre")
        try:
            killswitch("on", endpoints, False, False, False)
        except HoposError as exc:
            print(f"⚠ {exc}\n  Coupe-circuit en BLOCAGE TOTAL tant qu'aucun VPN n'est connecté.")
            killswitch("block", [], False, False, False)
    set_system_state("profile", name)
    journal("profile", name)
    print(f"Profil « {name} » appliqué. {PROFILES[name]}")
    return 0


# ===================================================================== 27
def browser(tor: bool) -> int:
    """Navigateur jetable : profil neuf en mémoire, bac à sable, détruit à la fermeture."""
    chrome = which("google-chrome-stable") or which("google-chrome")
    if not chrome:
        raise HoposError("Google Chrome est absent.")
    base = Path(tempfile.mkdtemp(prefix="hopos-browser-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None))
    prof = base / "profil"
    prof.mkdir(mode=0o700)
    # Profil neuf en mémoire, navigation privée, WebRTC limité au proxy (aucune fuite d'adresse IP).
    cmd = [chrome, f"--user-data-dir={prof}", "--incognito", "--no-first-run", "--no-default-browser-check",
           "--disable-background-networking", "--disable-sync", "--disk-cache-size=1",
           "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
    if tor:
        run(["systemctl", "is-active", "--quiet", "tor"], timeout=5)
        # Tout passe par Tor, résolution DNS comprise (aucune requête DNS locale).
        cmd += ["--proxy-server=socks5://127.0.0.1:9050",
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"]
    # Chrome a son propre bac à sable : pas de Firejail (il casserait celui de Chrome).
    journal("browser", "tor" if tor else "direct")
    try:
        os.spawnvp(os.P_WAIT, cmd[0], cmd)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print("Navigateur jetable fermé : profil détruit.")
    return 0


# ===================================================================== 28
def clean(files: list[str]) -> int:
    if not which("mat2"):
        raise HoposError("mat2 est absent.")
    code = 0
    for f in files:
        if not os.path.isfile(f):
            print(f"✘ {f} : fichier introuvable")
            code = 1
            continue
        res = run(["mat2", "--inplace", "--", f], timeout=120)
        print(f"{'✔' if res.returncode == 0 else '✘'} {f}" + ("" if res.returncode == 0 else f" : {res.stderr.strip()}"))
        code |= res.returncode
    journal("metadata-clean", f"{len(files)} fichier(s)")
    return code


# ===================================================================== 30
def rotate(action: str, interval: str) -> int:
    need_root("hopos rotate")
    if action == "now":
        res = run([STEALTH, "rotate"], timeout=120)
        print(res.stdout.strip())
        journal("rotate")
        return res.returncode
    if action == "disable":
        run(["systemctl", "disable", "--now", "hopos-rotate.timer"], timeout=20)
        print("Rotation planifiée désactivée.")
        return 0
    if not re.fullmatch(r"\d{1,3}(min|h)", interval):
        raise HoposError("Intervalle invalide (ex. 30min, 2h).")
    drop = Path("/etc/systemd/system/hopos-rotate.timer.d")
    drop.mkdir(parents=True, exist_ok=True)
    (drop / "interval.conf").write_text(f"[Timer]\nOnUnitActiveSec=\nOnUnitActiveSec={interval}\n")
    run(["systemctl", "daemon-reload"], timeout=20)
    run(["systemctl", "enable", "--now", "hopos-rotate.timer"], timeout=20)
    journal("rotate-enable", interval)
    print(f"Rotation MAC + nom d'hôte toutes les {interval} (coupe brièvement le réseau).")
    return 0


# ===================================================================== 31
def portal() -> int:
    """Portail captif : adresse annoncée par le réseau (RFC 8910) ou passerelle, dans le navigateur jetable."""
    url = ""
    for line in run(["nmcli", "-t", "-f", "DHCP4", "device", "show"], timeout=10).stdout.splitlines():
        m = re.search(r"captive_portal\s*=\s*(https?://\S+)", line)
        if m:
            url = m.group(1)
            break
    if not url:
        gw = re.search(r"default via (\S+)", run(["ip", "route", "show", "default"]).stdout)
        if not gw:
            raise HoposError("Aucune passerelle : êtes-vous connecté au Wi-Fi ?")
        url = f"http://{gw.group(1)}/"
    print(f"Portail : {url}\nOuverture dans le navigateur jetable (aucun service tiers contacté).")
    journal("captive-portal", url)
    chrome = which("google-chrome-stable") or which("google-chrome")
    if not chrome:
        return 1
    tmp = tempfile.mkdtemp(prefix="hopos-portail-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
    spawn([chrome, f"--user-data-dir={tmp}", "--incognito", "--no-first-run", "--no-default-browser-check", url])
    return 0


# ===================================================================== 32
def leaktest(as_json: bool) -> int:
    checks: list[tuple[str, bool, str]] = []
    route = run(["ip", "route", "show", "default"]).stdout
    dev = re.search(r"dev (\S+)", route)
    dev_name = dev.group(1) if dev else "-"
    tunnel = bool(re.match(r"(tun|wg|ppp)", dev_name))
    ks = run(["nft", "list", "table", "inet", "hopos_killswitch"], timeout=5).returncode == 0
    prof = get_profile()
    checks.append(("Route par défaut", tunnel or prof != "public", f"via {dev_name}"))
    checks.append(("Coupe-circuit", ks or prof != "public", "actif" if ks else "inactif"))
    try:
        resolv = Path("/etc/resolv.conf").read_text()
    except OSError:
        resolv = ""
    servers = re.findall(r"^nameserver\s+(\S+)", resolv, re.M)
    encrypted = any(s.startswith("127.") for s in servers)
    checks.append(("DNS", encrypted or prof in ("client", "standard"),
                   ", ".join(servers) + (" (chiffré)" if encrypted else " (en clair)")))
    v6 = re.findall(r"inet6 (2\S+|3\S+) scope global", run(["ip", "-6", "addr"]).stdout)
    checks.append(("IPv6 hors tunnel", not (v6 and tunnel and not ks), f"{len(v6)} adresse(s) globale(s)"))
    ttl = Path("/proc/sys/net/ipv4/ip_default_ttl").read_text().strip()
    ts = Path("/proc/sys/net/ipv4/tcp_timestamps").read_text().strip()
    checks.append(("Horodatage TCP", ts == "0", "désactivé" if ts == "0" else "ACTIVÉ (empreinte d'uptime)"))
    checks.append(("TTL", True, ttl))
    macs_ok, details = True, []
    for line in run(["ip", "-o", "link"]).stdout.splitlines():
        m = re.search(r"^\d+: (\w+):.*link/ether (\S+).*?(?:permaddr (\S+))?$", line)
        if m and not m.group(1).startswith(("docker", "veth", "br-", "virbr")):
            first = int(m.group(2).split(":")[0], 16)
            rnd = bool(first & 2) or (m.group(3) is not None and m.group(3) != m.group(2))
            macs_ok &= rnd or "state DOWN" in line
            details.append(f"{m.group(1)} {'aléatoire' if rnd else 'RÉELLE'}")
    checks.append(("Adresse MAC", macs_ok, ", ".join(details) or "-"))
    nm = " ".join(p.read_text() for p in Path("/etc/NetworkManager/conf.d").glob("*.conf")) if Path("/etc/NetworkManager/conf.d").is_dir() else ""
    checks.append(("Nom d'hôte en DHCP", "dhcp-send-hostname=false" in nm, "masqué" if "dhcp-send-hostname=false" in nm else "ENVOYÉ"))
    avahi = run(["systemctl", "is-active", "avahi-daemon"]).stdout.strip()
    checks.append(("mDNS (avahi)", avahi != "active", avahi or "inactif"))
    pol = Path("/etc/opt/chrome/policies/managed/hopos.json")
    webrtc_off = pol.exists() and '"WebRtcIPHandling"' in pol.read_text()
    checks.append(("WebRTC (Chrome)", webrtc_off, "limité" if webrtc_off else "ACTIF"))
    ok = all(c[1] for c in checks)
    if as_json:
        emit({"ok": ok, "profil": prof, "controles": [{"nom": n, "ok": o, "detail": d} for n, o, d in checks]}, True)
    else:
        print(f"Contrôle anti-fuite — profil {prof}")
        for n, o, d in checks:
            print(f"  {'✔' if o else '✘'} {n:<20} {d}")
        print("Résultat : " + ("aucune fuite détectée." if ok else "FUITES POSSIBLES, voir ✘."))
    return 0 if ok else 2

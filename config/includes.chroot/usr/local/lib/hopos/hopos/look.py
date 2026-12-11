"""Apparence et expérience : modes (calme/mission/alerte), mode présentation, widgets HUD."""

from __future__ import annotations

import ipaddress
import os
import re
import time
from pathlib import Path

from .common import (MODES, config_dir, data_dir, ensure_private_dir, get_mode, get_profile,
                     get_system_state, journal, mask, presentation_on, run, sound, which,
                     write_private)

WALLPAPERS = {
    "calme": "/usr/share/backgrounds/hopos/hopos-wallpaper.svg",
    "mission": "/usr/share/backgrounds/hopos/hopos-wallpaper-mission.svg",
    "alerte": "/usr/share/backgrounds/hopos/hopos-wallpaper-alerte.svg",
}
# Couleurs des modes (palette hopOS : vert calme, bleu mission, rouge alerte)
COLORS = {"calme": "12804F", "mission": "1D5FD1", "alerte": "C62F2F"}


# ------------------------------------------------------------------- 43
def set_mode(mode: str, quiet: bool = False) -> int:
    if mode not in MODES:
        print("Modes : " + ", ".join(MODES))
        return 1
    ensure_private_dir(config_dir())
    write_private(config_dir() / "mode", mode + "\n")
    if which("gsettings") and "GNOME" in os.environ.get("XDG_CURRENT_DESKTOP", ""):
        uri = "file://" + WALLPAPERS[mode]
        for key in ("picture-uri", "picture-uri-dark"):
            run(["gsettings", "set", "org.gnome.desktop.background", key, uri], timeout=5)
    if which("xfconf-query") and (os.environ.get("DISPLAY") or os.environ.get("SUDO_USER") is None):
        props = run(["xfconf-query", "-c", "xfce4-desktop", "-l"], timeout=5).stdout.split()
        for prop in props:
            if prop.endswith("/last-image"):
                run(["xfconf-query", "-c", "xfce4-desktop", "-p", prop, "-s", WALLPAPERS[mode]], timeout=5)
    if mode == "alerte":
        sound("alert")
    if not quiet:
        print(f"Mode {mode} activé.")
    return 0


# ------------------------------------------------------------------- 48
def presentation(state: str) -> int:
    flag = config_dir() / "presentation"
    if state == "on":
        write_private(flag, "1\n")
        if which("xfconf-query"):
            run(["xfconf-query", "-c", "xfce4-notifyd", "-p", "/do-not-disturb", "-n", "-t", "bool", "-s", "true"])
        if which("gsettings"):
            run(["gsettings", "set", "org.gnome.desktop.notifications", "show-banners", "false"], timeout=5)
        journal("presentation-on")
        print("Mode présentation ACTIF : IP, noms d'hôtes, identifiants et notifications masqués "
              "(HUD, invite du terminal, hopAI, cartes).")
    else:
        flag.unlink(missing_ok=True)
        if which("xfconf-query"):
            run(["xfconf-query", "-c", "xfce4-notifyd", "-p", "/do-not-disturb", "-n", "-t", "bool", "-s", "false"])
        if which("gsettings"):
            run(["gsettings", "set", "org.gnome.desktop.notifications", "show-banners", "true"], timeout=5)
        journal("presentation-off")
        print("Mode présentation désactivé.")
    return 0


# ------------------------------------------------------------------- 47
_GEO_CACHE: dict[str, str] = {}


def _country(ip: str) -> str:
    if ip in _GEO_CACHE:
        return _GEO_CACHE[ip]
    out = run(["geoiplookup", ip], timeout=3).stdout
    m = re.search(r"Country Edition: ([A-Z]{2}), ([^\n]+)", out)
    _GEO_CACHE[ip] = m.group(2).strip() if m else "?"
    return _GEO_CACHE[ip]


def _conky_safe(text: str) -> str:
    """Le texte est interprété par Conky (execpi) : « $ » doit être neutralisé (anti-injection)."""
    return text.replace("$", "$$").replace("\n", " ")[:60]


def hud() -> int:
    """Lignes Conky pour les widgets : mode, profil, VPN, coupe-circuit, mission, pays contactés."""
    mode = get_mode()
    c = COLORS[mode]
    present = presentation_on()
    lines = [f"${{color2}}Mode      ${{color {c}}}{mode.capitalize()}${{color}}"
             + ("   ${color3}présentation" if present else "")]
    lines.append(f"${{color2}}Profil    ${{color}}{_conky_safe(get_profile())}")
    links = run(["ip", "-o", "link", "show", "up"], timeout=3).stdout
    vpn = re.findall(r"^\d+: ((?:tun|wg|ppp)\w*)", links, re.M)
    ks = get_system_state("killswitch")
    lines.append("${color2}VPN       " + (f"${{color {COLORS['calme']}}}{_conky_safe(','.join(vpn))}" if vpn else "${color3}aucun")
                 + "${color2}  coupe-circuit " + (f"${{color}}{_conky_safe(ks)}" if ks else "${color2}off"))
    try:
        name = (data_dir() / "active_mission").read_text().strip()
    except OSError:
        name = ""
    if name:
        from .mission import load_meta, window_state
        from .security import vault_is_open

        if vault_is_open(name):
            try:
                inside, txt = window_state(load_meta(name))
                lines.append(f"${{color2}}Mission   ${{color {COLORS['mission']}}}{_conky_safe(mask(name) if present else name)}")
                lines.append(f"${{color2}}Fenêtre   {'${color}' if inside else '${color3}'}{_conky_safe(txt)}")
            except Exception:
                pass
        else:
            lines.append("${color2}Mission   ${color}coffre fermé")
    # Connexions sortantes par pays (base GeoIP locale : aucune requête réseau)
    ss = run(["ss", "-tnH", "state", "established"], timeout=3).stdout
    counts: dict[str, int] = {}
    for line in ss.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        peer = parts[-1].rsplit(":", 1)[0].strip("[]")
        try:
            ip = ipaddress.ip_address(peer)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            continue
        country = _country(str(ip)) if which("geoiplookup") else "?"
        counts[country] = counts.get(country, 0) + 1
    from .update import last_update_days

    days = last_update_days()
    if days is None or days > 7:
        lines.append("${color2}MàJ       ${color3}" + ("jamais" if days is None else f"{days:.0f} j")
                     + " ${color2}→ sudo hopos update")
    else:
        lines.append(f"${{color2}}MàJ       ${{color}}il y a {days:.0f} j")
    lines.append(f"${{color2}}Sortant   ${{color}}{sum(counts.values())} connexion(s)")
    for country, n in sorted(counts.items(), key=lambda kv: -kv[1])[:4]:
        lines.append(f"${{color2}}  {_conky_safe(country):<22}${{alignr}}${{color}}{n}")
    print("\n".join(lines))
    return 0


# ------------------------------------------------------------------- 46
def prompt_info() -> int:
    """Segment court pour l'invite du terminal (lu à chaque commande : doit être rapide)."""
    parts = [get_mode()]
    prof = get_profile()
    if prof != "standard":
        parts.append(prof)
    try:
        name = (data_dir() / "active_mission").read_text().strip()
        if name:
            parts.append("mission " + ("•••" if presentation_on() else name))
    except OSError:
        pass
    if get_system_state("killswitch"):
        parts.append("ks")
    print(" · ".join(parts))
    return 0

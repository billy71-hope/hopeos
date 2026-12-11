#!/usr/bin/env python3
"""Construit les paquets .deb de hopOS à partir de config/includes.chroot.

Usage : python3 packaging/build-debs.py            → dist/debs/*.deb
        python3 packaging/build-debs.py --check    → vérifie seulement la répartition des fichiers

Chaque fichier de includes.chroot appartient à exactement UN paquet (sinon : erreur).
Les numéros de version se changent dans VERSIONS ci-dessous, avec une ligne dans
packaging/CHANGELOG.md. Les paquets sont reproductibles (dates figées, propriétaire root).
"""

from __future__ import annotations

import fnmatch
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "config" / "includes.chroot"
OUT = ROOT / "dist" / "debs"
MAINTAINER = "hopOS <billy71-hope@users.noreply.github.com>"
EPOCH = 1764979200  # dates figées dans les archives (reproductibilité)

VERSIONS = {
    "hopos-radar": "2.2.2",
    "hopos-console": "2.2.6",
    "hopos-ia": "2.1.0",
    "hopos-identite": "2.2.8",
    "hopos-applications": "1.2.2",
    "hopos-gnome": "1.0.5",
    "hopos-navigateur": "1.0.2",
    "hopos-sans-marque": "1.0.0",
    "hopos-outils": "1.0.0",
    "hopos-outils-debian": "1.0.0",
    "hopos-developpement": "1.0.0",
}

RADAR_APPS = ("Radar", "RadarWeb", "RadarWifi", "Sentinelle", "Trafic", "Arsenal")
GUI_APPS = ("Missions", "Bouclier", "Anonymat", "Coffres", "Centre")

PACKAGES = {
    "hopos-radar": {
        "summary": "Outils réseau hopOS : Radar, Sentinelle, Radar Wi-Fi, Radar Web, Trafic",
        "description": [
            "Cartographie et audit de vulnérabilités du réseau connecté (Radar),",
            "surveillance défensive continue (Sentinelle), audit Wi-Fi passif,",
            "audit web non destructif et analyseur de paquets (moteur Wireshark).",
            "Utilisation réservée aux systèmes administrés ou sous autorisation écrite.",
        ],
        "depends": "python3 (>= 3.11), python3-gi, python3-gi-cairo, gir1.2-gtk-4.0, gir1.2-adw-1, "
                   "nmap, arp-scan, ieee-data, tshark, iw, network-manager, hydra, nikto, gobuster, sqlmap, onesixtyone, john, hashcat, "
                   "hopos-outils",
        "recommends": "wireshark",
        "files": ["usr/local/lib/hopos/radar/*", "usr/local/bin/hopos-radar", "usr/local/sbin/hopos-radard",
                  "usr/local/bin/hopos-sentinelle", "usr/local/bin/hopos-wifi", "usr/local/bin/hopos-web",
                  "usr/local/bin/hopos-trafic", "usr/local/bin/hopos-arsenal",
                  "etc/systemd/system/hopos-radar.service",
                  *[f"usr/share/applications/org.hopos.{a}.desktop" for a in RADAR_APPS],
                  *[f"usr/share/icons/hicolor/scalable/apps/org.hopos.{a}.svg" for a in RADAR_APPS]],
        "postinst": """
getent group sudo >/dev/null || groupadd --system sudo
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
	systemctl enable hopos-radar.service >/dev/null 2>&1 || true
	systemctl restart hopos-radar.service || true
fi
""",
        "prerm": """
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
	systemctl disable --now hopos-radar.service >/dev/null 2>&1 || true
fi
""",
    },
    "hopos-console": {
        "summary": "Console « hopos » et sécurité du poste hopOS",
        "description": [
            "Commande hopos (missions, coffres chiffrés, preuves, profils réseau, mises à jour),",
            "durcissement (hopos-harden), bouton panique, anonymat, rotation d'identité,",
            "surveillance antivirus et USB, checklists de pentest.",
        ],
        "depends": "python3 (>= 3.11), sudo, zenity",
        "recommends": "nftables, usbguard, aide, clamav, firejail, macchanger, conky-all, network-manager, "
                      "wireguard-tools, network-manager-openvpn",
        "files": ["usr/local/lib/hopos/hopos/*", "usr/local/bin/hopos", "usr/local/sbin/hopos-harden",
                  "usr/local/sbin/hopos-panic-root", "usr/local/sbin/hopos-stealth", "usr/local/bin/hopos-hud",
                  "usr/local/bin/hopos-shortcuts", "usr/local/bin/hopos-terminal", "etc/sudoers.d/91-hopos-panic",
                  "etc/systemd/system/hopos-aide-init.service", "etc/systemd/system/hopos-hostname.service",
                  "etc/systemd/system/hopos-proximity@.service", "etc/systemd/system/hopos-rotate.*",
                  "etc/systemd/system/hopos-usbguard-init.service", "etc/systemd/user/hopos-av-watch.service",
                  "usr/share/hopos/checklists/*", "usr/share/hopos/shell/*", "usr/share/sounds/hopos/*",
                  "usr/share/applications/hopos-panic.desktop", "usr/share/applications/hopos-shortcuts.desktop",
                  "etc/skel/.config/conky/*",
                  "usr/local/lib/hopos-face/*", "usr/local/sbin/hopos-face",
                  "usr/share/hopos/vpn/*", "etc/NetworkManager/dispatcher.d/90-hopos-vpn-killswitch"],
        "postinst": """
visudo -cf /etc/sudoers.d/91-hopos-panic >/dev/null || { echo "sudoers hopOS invalide" >&2; exit 1; }
install -d -m 0700 /var/log/hopos
[ -d /run/systemd/system ] && systemctl daemon-reload || true
""",
    },
    "hopos-ia": {
        "summary": "hopAI : assistant vocal et texte de hopOS (propulsé par Claude)",
        "description": [
            "Assistant intégré à hopOS : conversation vocale (mot d'activation « hopOS »),",
            "outils du poste en lecture seule, commandes soumises à confirmation.",
            "Connexion à un abonnement Claude via Claude Code (hopai --login).",
        ],
        "depends": "python3 (>= 3.11), python3-venv, python3-gi, gir1.2-gtk-4.0, zenity",
        "recommends": "nodejs, gnome-terminal | xfce4-terminal",
        "files": ["opt/hopai/src/*", "usr/share/applications/hopai.desktop", "usr/share/icons/hicolor/scalable/apps/hopai.svg",
                  "usr/local/bin/hopos-claude",
                  "usr/share/applications/hopos-claude.desktop"],
        "postinst": """
hopAI=/opt/hopai
if [ ! -x "$hopAI/venv/bin/python" ]; then
	python3 -m venv --system-site-packages "$hopAI/venv"
	"$hopAI/venv/bin/pip" install --no-cache-dir --quiet "$hopAI/src" || \\
		echo "hopAI : dépendances Python à installer (connexion Internet requise)" >&2
else
	# Mise à jour du code seul : aucune connexion nécessaire
	"$hopAI/venv/bin/pip" install --no-cache-dir --quiet --no-deps --force-reinstall "$hopAI/src" || true
fi
[ -x "$hopAI/venv/bin/hopai" ] && ln -sf "$hopAI/venv/bin/hopai" /usr/local/bin/hopai
[ -x "$hopAI/venv/bin/hopai" ] && ln -sf "$hopAI/venv/bin/hopai" /usr/local/bin/hopai
chmod -R u=rwX,go=rX "$hopAI"
""",
        "postrm": """
if [ "$1" = purge ]; then
	rm -rf /opt/hopai/venv
	rm -f /usr/local/bin/hopai /usr/local/bin/hopai
fi
""",
    },
    "hopos-applications": {
        "summary": "Applications graphiques hopOS : Missions, Bouclier, Anonymat, Coffres, Centre",
        "description": [
            "Interfaces graphiques de la console hopos : missions de pentest (périmètre,",
            "notes, preuves, identifiants, checklists), sécurité du poste, anonymat,",
            "coffres chiffrés et centre de contrôle (lanceur, apparence, mises à jour).",
            "Les actions système passent par pkexec et une liste fermée d'actions.",
        ],
        "depends": "hopos-console (>= 2.2.0), hopos-radar (>= 2.2.0), python3-gi, gir1.2-gtk-4.0, "
                   "gir1.2-adw-1, pkexec, zenity",
        "recommends": "gnome-terminal | xfce4-terminal, mat2, gocryptfs",
        "files": ["usr/local/lib/hopos/hoposgui/*", "usr/local/sbin/hopos-gui-admin",
                  "usr/share/polkit-1/actions/org.hopos.gui-admin.policy",
                  *[f"usr/local/bin/hopos-{a.lower()}" for a in GUI_APPS],
                  *[f"usr/share/applications/org.hopos.{a}.desktop" for a in GUI_APPS],
                  *[f"usr/share/icons/hicolor/scalable/apps/org.hopos.{a}.svg" for a in GUI_APPS]],
    },
    "hopos-identite": {
        "summary": "Identité visuelle, accueil et dépôt de mises à jour de hopOS",
        "description": [
            "Nom du système, thèmes (bureau, terminal, connexion, GRUB, Plymouth),",
            "fonds d'écran, assistant de premier démarrage, raccourcis, applications web",
            "et rebranding automatique après chaque mise à jour.",
        ],
        "depends": "librsvg2-bin, python3-gi, gir1.2-gtk-3.0, python3-gi-cairo",
        "recommends": "plymouth, fastfetch, fonts-ibm-plex, hopos-gnome",
        "files": ["usr/local/sbin/hopos-rebrand", "etc/apt/apt.conf.d/99hopos-rebrand", "usr/share/hopos/brand/*",
                  "usr/share/hopos/grub-theme/*", "usr/share/backgrounds/hopos/*", "usr/share/plymouth/themes/hopos/*",
                  "usr/share/themes/hopOS-Greeter/*", "etc/lightdm/*", "usr/share/xfce4/terminal/colorschemes/*",
                  "etc/xdg/fastfetch/*", "etc/dpkg/dpkg.cfg.d/hopos-sans-marque", "usr/share/gnome-background-properties/hopos.xml", "etc/firefox-esr/*", "etc/firefox/*", "usr/local/bin/hopos-first-login",
                  "usr/local/bin/hopos-welcome", "usr/local/bin/hopos-webapp",
                  "usr/share/applications/hopos-*.desktop", "usr/share/icons/hicolor/scalable/apps/hopos.svg",
                  "etc/skel/.config/autostart/*", "usr/share/doc/hopos/*",
                  "usr/share/keyrings/hopos-archive-keyring.gpg", "etc/apt/sources.list.d/hopos.sources",
                  "etc/apt/preferences.d/hopos",
                  # Bureau : barre du haut, dock, cercle des applications, liste plein écran, panneau d'état
                  "usr/local/lib/hopos/orbite/*", "usr/local/bin/hopos-orbite", "usr/local/bin/hopos-apps",
                  "usr/local/bin/hopos-barre-etat", "usr/local/bin/hopos-bureau", "usr/share/hopos/rofi/*",
                  "usr/share/hopos/menus/*", "etc/skel/.config/xfce4/*"],
        "postinst": """
[ -x /usr/local/sbin/hopos-rebrand ] && /usr/local/sbin/hopos-rebrand || true
# Démarrage aux couleurs de hopOS : thème GRUB et écran Plymouth avec le logo
if [ -d /boot/grub ] && command -v rsvg-convert >/dev/null; then
	T=/boot/grub/themes/hopos
	mkdir -p "$T"
	cp /usr/share/hopos/grub-theme/theme.txt /usr/share/hopos/grub-theme/select_*.png "$T/"
	rsvg-convert -w 1920 -h 1080 -b '#F7F9FB' -o "$T/background.png" /usr/share/hopos/grub-theme/background.svg || true
	command -v update-grub >/dev/null && update-grub >/dev/null 2>&1 || true
fi
P=/usr/share/plymouth/themes/hopos
if [ -d "$P" ] && command -v rsvg-convert >/dev/null; then
	rm -f "$P/ring.png" "$P/ring.svg"
	rsvg-convert -w 360 -o "$P/logo.png" /usr/share/hopos/brand/logo-hopos.svg || true
	if command -v plymouth-set-default-theme >/dev/null; then
		plymouth-set-default-theme hopos || true
		command -v update-initramfs >/dev/null && update-initramfs -u >/dev/null 2>&1 || true
	fi
fi
""",
    },
    "hopos-gnome": {
        "summary": "Bureau GNOME de hopOS : connexion, démarrage et bureau aux couleurs de hopOS",
        "description": [
            "Remplace le bureau XFCE de Kali par GNOME : écran de connexion hopOS (GDM),",
            "logo hopOS au démarrage (Plymouth), fond d'écran, dock, applications favorites,",
            "terminal noir et raccourcis hopOS. hopos-gnome retirer-xfce désinstalle l'ancien bureau.",
        ],
        "depends": "gdm3, gnome-shell, gnome-session, gnome-terminal, nautilus, gnome-control-center, "
                   "gnome-shell-extension-dashtodock, gnome-shell-extension-appindicator, dconf-cli, "
                   "libglib2.0-bin, libglib2.0-dev-bin, librsvg2-bin, plymouth, gnome-screenshot, hopos-identite (>= 2.2.0)",
        "recommends": "fonts-ibm-plex, gnome-text-editor, gnome-calculator, gnome-system-monitor, loupe, "
                      "file-roller, gnome-disk-utility, gnome-tweaks",
        "files": ["usr/share/hopos/gnome/*", "usr/local/sbin/hopos-gnome", "usr/local/sbin/hopos-gnome-theme",
                  "etc/dconf/db/hopos.d/*", "usr/share/gdm/dconf/95-hopos-settings",
                  "etc/default/grub.d/zz-hopos-splash.cfg", "etc/apt/apt.conf.d/99hopos-gnome-theme"],
        "postinst": """
/usr/local/sbin/hopos-gnome activer || true
""",
        "postrm": """
if [ "$1" = remove ] || [ "$1" = purge ]; then
	F=/usr/share/gnome-shell/gnome-shell-theme.gresource
	if [ "$(dpkg-divert --truename "$F")" = "$F.base" ]; then
		rm -f "$F"
		dpkg-divert --quiet --package hopos-gnome --rename --remove "$F"
	fi
	rm -f /var/lib/hopos/gnome-theme.empreinte
	rm -f /usr/share/hopos/gnome/logo-connexion.png
	command -v dconf >/dev/null && dconf update || true
	command -v update-grub >/dev/null && update-grub >/dev/null 2>&1 || true
fi
""",
    },
    "hopos-outils": {
        "summary": "Outils de sécurité absents de Debian (Metasploit, Burp Suite, ZAP, nuclei…)",
        "description": [
            "Quarante outils installés depuis leurs sources officielles, à des versions figées",
            "et vérifiées par empreinte SHA-256 : sudo hopos-outils installer.",
            "Mis à jour par hopos update ; lanceurs rangés dans les dossiers hopOS.",
        ],
        "depends": "python3, curl, git, gnupg, pipx, python3-venv, ruby, ruby-dev, build-essential, pkg-config, "
                   "libcurl4-openssl-dev, zlib1g-dev, liblzma-dev, libpcap0.8t64, openjdk-21-jre, gdb, desktop-file-utils",
        "files": ["usr/local/sbin/hopos-outils", "usr/share/hopos/outils/*"],
        "postinst": """
if [ "$1" = configure ] && [ -z "$2" ]; then
    echo "hopOS : installez les outils de sécurité avec : sudo hopos-outils installer"
fi
""",
    },
    "hopos-sans-marque": {
        "summary": "Aucune marque d'une autre distribution dans hopOS",
        "description": [
            "Remplace desktop-base (thèmes et fonds Debian) et interdit l'interface d'autres",
            "distributions (bureau XFCE, LightDM, thèmes Kali, Firefox) : hopOS fournit son",
            "propre bureau GNOME, son identité visuelle et Google Chrome.",
        ],
        "depends": "hopos-identite",
        "provides": "desktop-base",
        "conflicts": "desktop-base, hopos-sans-kali",
        "replaces": "desktop-base, hopos-sans-kali",
        "files": ["etc/apt/preferences.d/hopos-sans-marque"],
    },
    "hopos-navigateur": {
        "summary": "Google Chrome, navigateur de hopOS, à la place de Firefox",
        "description": [
            "Ajoute le dépôt officiel de Google (clé vérifiée par son empreinte) et règle Chrome comme",
            "navigateur par défaut, avec des règles de confidentialité hopOS (télémétrie coupée, WebRTC",
            "limité, DNS de hopOS respecté, signets de sécurité). « sudo hopos-navigateur installer »",
            "installe Chrome et retire Firefox. Fournit « firefox » pour que le retrait de Firefox",
            "n'emporte pas les paquets de bureau de la base qui le demandent.",
        ],
        "depends": "gnupg, apt",
        "provides": "firefox",
        "files": ["usr/local/sbin/hopos-navigateur", "usr/share/hopos/navigateur/*",
                  "etc/opt/chrome/policies/managed/hopos.json", "etc/xdg/gnome-mimeapps.list"],
        "postinst": """
/usr/local/sbin/hopos-navigateur depot || true
[ -x /usr/bin/google-chrome-stable ] && /usr/local/sbin/hopos-navigateur defaut || true
""",
    },
}

EXEC_DIRS = ("usr/local/bin/", "usr/local/sbin/")
SPECIAL_MODES = {"etc/sudoers.d/91-hopos-panic": 0o440, "usr/local/sbin/hopos-harden": 0o750,
                 "etc/NetworkManager/dispatcher.d/90-hopos-vpn-killswitch": 0o755,
                 "usr/share/hopos/vpn/installer-serveur-wireguard.sh": 0o755}
COMMON_POSTINST = """
if command -v gtk-update-icon-cache >/dev/null; then gtk-update-icon-cache -q -f /usr/share/icons/hicolor || true; fi
if command -v update-desktop-database >/dev/null; then update-desktop-database -q /usr/share/applications || true; fi
"""


DOC_DIR = "usr/share/doc/hopos/"
DOC_SOURCES = {DOC_DIR + p.name: p for p in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")),
                                              *sorted((ROOT / "docs").glob("*.html"))]}


def paquets_edition_complete(cible: str) -> str:
    """Paquets des blocs « #if HOPOS_EDITION complete » marqués « # paquet : <cible> » (listes du build)."""
    noms: set[str] = set()
    for liste in sorted((ROOT / "config/package-lists").glob("*.list.chroot")):
        dans, dest = False, ""
        for ligne in liste.read_text(encoding="utf-8").splitlines():
            ligne = ligne.strip()
            if ligne.startswith("#if "):
                dans, dest = True, ""
            elif ligne.startswith("#endif"):
                dans = False
            elif dans and ligne.startswith("# paquet :"):
                dest = ligne.split(":", 1)[1].strip()
            elif dans and dest == cible and ligne and not ligne.startswith("#"):
                noms.add(ligne.split()[0])
    if not noms:
        sys.exit(f"{cible} : aucun paquet trouvé dans les listes du build")
    return ", ".join(sorted(noms))


PACKAGES["hopos-outils-debian"] = {
    "summary": "Outils de sécurité et d'OSINT de Debian pour hopOS (édition légère)",
    "description": [
        "Installe les outils de sécurité fournis par Debian que l'ISO complète contient déjà",
        "(nmap, Wireshark, sqlmap, John, Hashcat, Aircrack-ng, Bettercap, Autopsy, OSINT…).",
        "Les outils hors Debian (Metasploit, Burp Suite…) : sudo hopos-outils installer.",
    ],
    "depends": "hopos-identite, hopos-outils",
    "recommends": paquets_edition_complete("hopos-outils-debian"),
    "files": [],
}
PACKAGES["hopos-developpement"] = {
    "summary": "Développement, serveurs et création pour hopOS (édition légère)",
    "description": [
        "Langages et outils de développement, serveurs et bases de données (arrêtés par défaut),",
        "Docker, Podman, et logiciels de création (Inkscape, GIMP, Krita, Blender).",
    ],
    "depends": "hopos-identite",
    "recommends": paquets_edition_complete("hopos-developpement"),
    "files": [],
}


def source(rel: str) -> Path:
    return DOC_SOURCES.get(rel, SRC / rel)


def owner(rel: str) -> str | None:
    """Premier paquet dont un motif correspond (l'ordre de PACKAGES fait foi)."""
    for name, spec in PACKAGES.items():
        for pat in spec["files"]:
            if fnmatch.fnmatchcase(rel, pat):
                return name
    return None


def assign() -> dict[str, list[str]]:
    result: dict[str, list[str]] = {n: [] for n in PACKAGES}
    orphans = []
    for path in sorted(SRC.rglob("*")):
        if path.is_dir() or "__pycache__" in path.parts or path.suffix == ".pyc" \
                or any(part.endswith(".egg-info") for part in path.parts):  # artefacts de build Python
            continue
        rel = path.relative_to(SRC).as_posix()
        if rel.startswith("var/cache/hopos-extras/"):  # pré-téléchargements du build, jamais empaquetés
            continue
        if rel == "etc/hopos/edition":  # écrit par build.sh (édition légère ou complète), propre à chaque ISO
            continue
        pkg = owner(rel)
        (result[pkg] if pkg else orphans).append(rel)
    # Documentation : toujours prise à la source (README.md, docs/), même si la copie de l'ISO est périmée
    for rel in DOC_SOURCES:
        pkg = owner(rel)
        if pkg and rel not in result[pkg]:
            result[pkg].append(rel)
    if orphans:
        sys.exit("Fichiers sans paquet (ajoutez un motif dans PACKAGES) :\n  " + "\n  ".join(orphans))
    return result


def mode_for(rel: str) -> int:
    if rel in SPECIAL_MODES:
        return SPECIAL_MODES[rel]
    if rel.startswith(EXEC_DIRS):
        return 0o755
    return 0o644


def script(body: str, common: bool) -> str:
    return "#!/bin/sh\nset -e\n" + body.strip("\n") + "\n" + (COMMON_POSTINST if common else "") + "exit 0\n"


def build(name: str, files: list[str]) -> Path:
    spec, version = PACKAGES[name], VERSIONS[name]
    with tempfile.TemporaryDirectory(prefix=f"{name}-") as tmp:
        stage = Path(tmp) / "pkg"
        size = 0
        for rel in files:
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source(rel), dst)
            os.chmod(dst, mode_for(rel))
            size += dst.stat().st_size
        debian = stage / "DEBIAN"
        debian.mkdir(mode=0o755, parents=True)
        desc = "\n".join(" " + (line or ".") for line in spec["description"])
        control = (f"Package: {name}\nVersion: {version}\nSection: admin\nPriority: optional\n"
                   f"Architecture: all\nMaintainer: {MAINTAINER}\nInstalled-Size: {size // 1024 + 1}\n"
                   f"Depends: {spec['depends']}\n")
        if spec.get("recommends"):
            control += f"Recommends: {spec['recommends']}\n"
        for champ in ("provides", "conflicts", "replaces"):
            if spec.get(champ):
                control += f"{champ.capitalize()}: {spec[champ]}\n"
        control += f"Homepage: https://github.com/billy71-hope/hopos\nDescription: {spec['summary']}\n{desc}\n"
        (debian / "control").write_text(control, encoding="utf-8")
        conf = [f"/{r}" for r in files if r.startswith("etc/")]
        if conf:
            (debian / "conffiles").write_text("\n".join(conf) + "\n", encoding="utf-8")
        for hook in ("preinst", "postinst", "prerm", "postrm"):
            body = spec.get(hook, "")
            if hook == "postinst" or body:
                p = debian / hook
                p.write_text(script(body, hook == "postinst"), encoding="utf-8")
                os.chmod(p, 0o755)
        for p in [stage, *stage.rglob("*")]:
            if p.is_dir():
                os.chmod(p, 0o755)
            os.utime(p, (EPOCH, EPOCH), follow_symlinks=False)
        OUT.mkdir(parents=True, exist_ok=True)
        deb = OUT / f"{name}_{version}_all.deb"
        env = {**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH)}
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(stage), str(deb)],
                       check=True, env=env, stdout=subprocess.DEVNULL)
        return deb


def main() -> int:
    groups = assign()
    for name, files in groups.items():
        print(f"{name:18} {VERSIONS[name]:8} {len(files):3} fichiers")
    if "--check" in sys.argv:
        return 0
    if OUT.exists():
        for old in OUT.glob("*.deb"):
            old.unlink()
    for name, files in groups.items():
        deb = build(name, files)
        print(f"  → {deb.relative_to(ROOT)} ({deb.stat().st_size // 1024} Ko)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

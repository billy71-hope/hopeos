#!/usr/bin/env python3
"""Génère site/index.html et site/auteur.html, et compile la feuille de style.

Usage : python3 site/construire.py

L'ISO hopOS 1.0.0 n'est pas encore en ligne : tant que ISO_URL est vide, la page
affiche « Bientôt disponible » à la place du bouton de téléchargement.
"""
import html
import subprocess
from pathlib import Path

ICI = Path(__file__).resolve().parent
ISO = "hopOS-1.0.0-leger-amd64.iso"
TAILLE_ISO = "environ 4 Go"
ISO_URL = ""   # lien direct de l'ISO (un seul fichier), à remplir à la mise en ligne
SHA256 = ""    # empreinte officielle, à remplir à la mise en ligne


def terminal(label: str, commandes: list[str]) -> str:
    lignes = "\n".join(
        f'<span class="terminal__line" data-cmd="{html.escape(c)}"><span class="terminal__prompt" aria-hidden="true">$ </span>{html.escape(c)}</span>'
        for c in commandes)
    return (f'<div class="terminal"><span class="terminal__label">{html.escape(label)}</span>'
            f'<pre class="terminal__code"><code>{lignes}</code></pre></div>')


def bouton_iso(en: bool = False) -> str:
    if ISO_URL:
        texte = "Download the ISO" if en else "Télécharger l'ISO"
        return (f'<a class="button button--primary" href="{html.escape(ISO_URL)}" download>{texte}</a>')
    return ('<span class="button button--primary" aria-disabled="true">'
            + ("Coming soon" if en else "Bientôt disponible") + "</span>")


def empreinte(en: bool = False) -> str:
    if SHA256:
        return f"<p><code>{html.escape(SHA256)}</code></p>"
    texte = ("The official checksum will be published here together with the ISO." if en
             else "L'empreinte officielle sera publiée ici en même temps que l'ISO.")
    return f'<p class="download__pending">{html.escape(texte)}</p>'


def blocs(en: bool) -> dict[str, str]:
    taille = TAILLE_ISO.replace("environ", "about").replace("Go", "GB") if en else TAILLE_ISO
    b = {
        "ISO_NOM": ISO,
        "TAILLE_ISO": taille,
        "BOUTON_ISO": bouton_iso(en),
        "HERO_ISO_META": taille if ISO_URL else ("coming soon" if en else "bientôt disponible"),
        "EMPREINTE": empreinte(en),
        "VERIFIER_LINUX": terminal("Linux", [f"sha256sum {ISO}"]),
        "VERIFIER_AUTRES": terminal("macOS and Windows" if en else "macOS et Windows",
                                    [f"shasum -a 256 {ISO}", f"certutil -hashfile {ISO} SHA256"]),
        "USB_LISTER": terminal("Linux: find the stick" if en else "Linux : repérer la clé", ["lsblk -d -o NAME,SIZE,MODEL,TRAN"]),
        "OUTILS": terminal("hopOS terminal, once installed" if en else "Terminal de hopOS, une fois installé",
                           ["sudo apt update", "sudo apt install hopos-outils-debian", "sudo hopos-outils installer"]),
        "USB_ECRIRE": terminal("Linux: write the ISO (replace sdX)" if en else "Linux : écrire l'ISO (remplacez sdX)",
                               [f"sudo dd if={ISO} of=/dev/sdX bs=4M status=progress conv=fsync"]),
        "FOOTER": (ICI / "footer.partiel.html").read_text(encoding="utf-8").rstrip("\n"),
        "FOOTER_EN": (ICI / "footer.en.partiel.html").read_text(encoding="utf-8").rstrip("\n"),
    }
    return b


for page, en in (("index", False), ("auteur", False), ("en", True)):
    modele = (ICI / f"{page}.modele.html").read_text(encoding="utf-8")
    for cle, valeur in blocs(en).items():
        modele = modele.replace("{{" + cle + "}}", valeur)
    assert "{{" not in modele, f"variable non remplacée dans {page}"
    (ICI / f"{page}.html").write_text(modele, encoding="utf-8")
subprocess.run(["sassc", "-t", "compressed", str(ICI / "scss/main.scss"), str(ICI / "assets/css/main.css")], check=True)
print("site/index.html, site/auteur.html, site/en.html et assets/css/main.css générés")

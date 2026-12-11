# Guide hopOS 1.0.0 — console `hopos`

## Résumé

`hopos` regroupe en une seule commande toutes les fonctions propres à hopOS : sécurité du poste,
anonymat réseau, outils de mission et apparence. `hopos --help` liste les commandes ;
`hopos <commande> --help` en détaille une. Les commandes marquées **(sudo)** modifient le système.
hopAI connaît ces commandes et peut vous les proposer à la voix.

## Raccourcis clavier

| Raccourci | Action |
|---|---|
| **Ctrl+H** | **Afficher / masquer l'aide-mémoire des raccourcis** |
| Super+Espace | Parler à hopAI / l'interrompre |
| Super+Maj+Échap | **Bouton panique** |
| Super+Impr | Capture de preuve annotée |
| Super+M / Super+C | Mode mission / mode calme |

## 1. Sécurité du poste

| Fonction | Commande |
|---|---|
| État global | `hopos status` |
| Panique : verrouillage, réseau coupé, coffres fermés, agents de clés purgés | `hopos panic` · `hopos panic --poweroff` · `hopos panic --restore` |
| Coupe-circuit VPN/Tor (rien ne sort hors du tunnel) | `sudo hopos killswitch on [--endpoint hôte:port/udp] [--tor] [--lan]` · `off` · `status` |
| Démarrage amnésique (tout en RAM, rien n'est écrit) | Menu de démarrage : « hopOS — amnésique (RAM) » |
| Coffre chiffré | `hopos vault create|open|close|list|destroy <nom>` |
| Blocage BadUSB (USBGuard) | `hopos usb list` · `hopos usb allow <n°>` · `hopos usb block <n°>` |
| Code panique LUKS (efface l'en-tête si saisi au démarrage) | `sudo dpkg-reconfigure cryptsetup-nuke-password` |
| Intégrité des fichiers système (AIDE) | Initialisée au premier démarrage du système installé ; contrôle quotidien |
| Antivirus des téléchargements et clés USB | Automatique (service `hopos-av-watch`), quarantaine dans `~/.local/share/hopos/quarantaine` |
| Bacs à sable | Firefox, lecteur PDF, LibreOffice, lecteurs multimédias via Firejail |
| Pare-feu sortant par application | OpenSnitch (fenêtre de décision à chaque nouvelle application) |
| Verrouillage par éloignement du téléphone (expérimental) | `sudo hopos proximity enable AA:BB:CC:DD:EE:FF` |
| Journal infalsifiable | `hopos journal verify|show|add "texte"` · `sudo hopos fss-setup` |

> **Coffre détruit** = clé maîtresse écrasée : les données deviennent illisibles, même récupérées sur le disque.

## 2. Anonymat (OPSEC)

| Fonction | Commande |
|---|---|
| Profils réseau | `sudo hopos profile client|maison|public` |
| Déguisement d'empreinte (nom, MAC constructeur, TTL, classe DHCP) | `sudo hopos disguise windows|imprimante|iphone|linux` |
| Navigateur jetable (profil en mémoire, détruit à la fermeture) | `hopos browser [--tor]` |
| Suppression des métadonnées | `hopos clean fichier.pdf photo.jpg` |
| DNS chiffré / DNS local | `sudo hopos dns chiffre|local` |
| Rotation MAC + nom d'hôte | `sudo hopos rotate now` · `sudo hopos rotate enable 2h` · `disable` |
| Portail captif sans service tiers | `hopos portal` |
| Contrôle anti-fuite | `hopos leaktest` |

| Profil | Furtif | DNS | Déguisement | Coupe-circuit |
|---|---|---|---|---|
| client | oui | réseau local (AD) | Windows | non |
| maison | non | chiffré | — | non |
| public | oui | chiffré | — | **oui** (blocage total sans VPN) |

**Limites honnêtes** : le déguisement modifie ce que voit un observateur passif (nom, MAC, TTL, DHCP),
pas la pile TCP ; une détection d'OS active (`nmap -O`) peut encore reconnaître Linux.

## 3. Missions de pentest

```sh
hopos mission new acme --client "ACME SA" --scope 10.10.0.0/24,acme.fr \
     --start "2026-12-08 09:00" --end "2026-12-12 18:00"
hopos mission status            # tableau de bord
hopos note 10.10.0.5 "SMB signing désactivé"
hopos evidence "RCE sur l'intranet"   # ou Super+Impr
nmap -sV -oX ~/Missions/acme/scans/reseau.xml 10.10.0.0/24
hopos map                       # carte SVG des hôtes et services
hopos checklist ad              # web | ad | wifi | mobile
hopos creds add --host dc01.acme.fr --user svc_backup --service smb
hopos schedule --at "2026-12-09 22:00" -- nmap -sV 10.10.0.0/24
sudo hopos lab start dvwa       # dvwa | juiceshop | webgoat, lié à 127.0.0.1
hopos mission close             # tout est rechiffré
```

- Chaque mission vit dans un **coffre chiffré** (`~/Missions/<nom>`), fermé automatiquement après 60 min d'inactivité.
- Le **périmètre** et la **fenêtre horaire** sont vérifiés par `hopos schedule` et par hopAI avant toute commande proposée.
  C'est un garde-fou, pas une garantie : vous restez responsable du respect de l'autorisation.
- Labo Active Directory : non inclus (il nécessite des machines virtuelles Windows) ; voir le projet GOAD.

## 4. Outils : Debian, outils de référence et OSINT

- **Outils de sécurité de Debian** (environ 270) : nmap, Wireshark, sqlmap, John, Hashcat, Aircrack-ng, Hydra, Nikto, ffuf, Gobuster, Bettercap, Impacket, Autopsy, Sleuth Kit, Recon-ng…
- **Outils de référence absents de Debian** (`hopos-outils`, 40 outils) : Metasploit, Burp Suite, ZAP, Ghidra, radare2, JADX, nuclei, httpx, Subfinder, Katana, Naabu, dnsx, Amass, theHarvester, gowitness, feroxbuster, WPScan, NetExec, Impacket, Responder, Evil-WinRM, BloodHound.py, Certipy, enum4linux-ng, mitm6, Coercer, Kerbrute, Chisel, Ligolo-ng, pspy, LinPEAS/WinPEAS, mitmproxy, Volatility 3, TruffleHog, GEF, Kismet, SecLists, Exploit-DB.
  Chaque outil vient de son auteur, à une version figée et vérifiée par empreinte SHA-256. `hopos-outils liste` affiche leur état ; `sudo hopos update` les met à jour.
- **Outils Kali, facultatifs** : `sudo hopos-outils kali activer` branche le dépôt Kali en priorité basse ; on installe ensuite un outil précis (`sudo apt install <outil>`). Aucun paquet du système ne vient alors de Kali, et son interface reste interdite.
- **Équivalents d'outils propres à Parrot** : AnonSurf par `sudo hopos killswitch on --tor` (avec tor, torsocks, proxychains4), zuluCrypt par SiriKali et gocryptfs. On y trouve aussi OnionShare, BleachBit, KeePassXC et Tor Browser (torbrowser-launcher).
- **OSINT** : Recon-ng, Sherlock, Maigret, Holehe, GHunt, Toutatis, socialscan, PhoneInfoga, Instaloader, exiftool, theHarvester, Amass, Subfinder, httpx, waybackurls, gowitness, TruffleHog, Gitleaks, Shodan (CLI).
  Méthodologie : `hopos checklist osint`.

> Les outils Python hors dépôts (Maigret, Holehe, GHunt, Toutatis, socialscan, frida-tools) sont installés via pipx, chacun dans son propre environnement et en version figée.
> PhoneInfoga et waybackurls sont vérifiés par SHA-256.
> **Éthique et loi** : l'OSINT sur des personnes est encadré (RGPD). Ne collectez que dans le périmètre autorisé et supprimez les données en fin de mission.

## 5. Mises à jour — `hopos update`

| Commande | Effet |
|---|---|
| `hopos update --check` | Ce qui est disponible : paquets, outils hors dépôts, date de la dernière mise à jour (sans sudo) |
| `sudo hopos update` | Mise à jour complète et sûre |
| `sudo hopos update --force` | Même en profil client ou pendant une mission (déconseillé) |

Étapes de `sudo hopos update` :
1. Bloque en profil client ou pendant une mission ouverte (le trafic de mise à jour trahit la présence d'un poste de pentest).
2. **Contrôle d'intégrité AIDE avant** : une altération est signalée avant que la nouvelle base ne l'efface.
3. Système Debian (`apt full-upgrade`) en **conservant les configurations hopOS**, puis outils `hopos-outils`.
4. Claude Code (hopAI).
5. Outils OSINT installés via pipx.
6. Signatures antivirus.
7. OpenSnitch, PhoneInfoga et waybackurls : nouvelles versions **signalées**, jamais installées sans vérification d'empreinte.
8. Recalcul de la base AIDE, inscription au journal infalsifiable, alerte si un redémarrage est nécessaire.

Le HUD affiche « MàJ » en rouge après 7 jours. hopAI peut vérifier (« hopOS, y a-t-il des mises à jour ? ») et proposer la commande.

## 6. Développement web, serveurs et design

| Domaine | Outils |
|---|---|
| Éditeur | Code - OSS (VS Code libre), Neovim, lazygit, tmux, police Fira Code |
| Langages | Node.js + npm + Yarn, PHP + Composer, Python + Poetry, Go, Rust + Cargo, Ruby + Bundler, Java 21 + Maven + Gradle, Hugo |
| Outils | git-lfs, HTTPie, jq, yq, mkcert (HTTPS local) |
| Serveurs | Nginx, Apache, Caddy, PHP-FPM, Certbot |
| Bases de données | PostgreSQL, MariaDB, Redis, SQLite + DB Browser, DBeaver |
| Conteneurs et infrastructure | Docker + Compose + Buildx, Podman, kubectl, Ansible, Terraform |
| Transfert et accès | FileZilla, Remmina |
| Tests de charge | wrk, siege, ab |
| Design | **Figma**, **Notion**, **Penpot** (applications web isolées), Inkscape, GIMP, Krita, Blender |
| Médias web | ffmpeg, optipng, jpegoptim, webp, ImageMagick |

- **Aucun serveur ne démarre tout seul** : `sudo systemctl start nginx` (ou postgresql, mariadb, redis-server, docker…), puis `stop` après usage.
- **Figma, Notion, Penpot** : chacun a sa propre fenêtre et son profil séparé (session conservée), isolé de ta navigation et en bac à sable.
  Il n'existe pas d'application Linux officielle de Figma ni de Notion : c'est leur version web.
- **Motion** (animations web, motion.dev) : bibliothèque à installer dans chaque projet avec `npm install motion`.

## 7. Apparence

| Fonction | Commande |
|---|---|
| Modes | `hopos mode calme|mission|alerte` (couleurs, fond d'écran, HUD, hopAI) |
| Mode présentation (masque IP, noms, identifiants, notifications) | `hopos present on|off` |
| Assistant de premier démarrage | `hopos-welcome` |
| Sons | `hopos sound welcome|listen|done|alert|panic|capture|notify` · silence : `touch ~/.config/hopos/muted` |

Le mode **alerte** s'active tout seul après une panique ou une détection antivirus.

## Conclusion

Utilisez `hopos status` et `hopos leaktest` avant chaque mission, gardez la clé de vérification
du journal (`hopos fss-setup`) hors du PC, et testez le bouton panique une fois pour connaître son effet.

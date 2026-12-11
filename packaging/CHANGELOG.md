# Journal des versions hopOS

Chaque nouvelle version d'un paquet se déclare dans `VERSIONS` (`packaging/build-debs.py`) et dans ce fichier.

## 9 décembre 2026 — hopOS devient une distribution indépendante basée sur Debian

- **hopos-identite 2.2.8** : documentation intégrée à jour (base Debian, édition légère, installation des outils).
- **Première ISO : hopOS 1.0.0, édition légère** (`sudo ./build.sh --neuf --rapide --leger`, `hopOS-1.0.0-leger-amd64.iso`, environ 4 Go) : système, bureau, applications et sécurité ; les outils s'ajoutent après l'installation avec **hopos-outils-debian 1.0.0** (outils Debian) et `sudo hopos-outils installer`. **hopos-developpement 1.0.0** regroupe développement, serveurs et création.
- **Base** : Debian 13 « trixie » (dépôts et mises à jour de sécurité Debian). Plus aucun paquet Kali dans hopOS.
- **Outils** : environ 270 outils de sécurité de Debian, et **hopos-outils 1.0.0** (nouveau) : 40 outils de référence absents de Debian (Metasploit, Burp Suite, ZAP, Ghidra, radare2, nuclei, NetExec, Impacket, Responder, Evil-WinRM, SecLists, Exploit-DB…), installés depuis leurs sources officielles à des versions figées et vérifiées (SHA-256), mis à jour par `hopos update`, rangés dans les dossiers d'applications.
- **Outils Kali à la demande** : `sudo hopos-outils kali activer` (priorité basse : aucun paquet du système ne vient de Kali, interface Kali interdite).
- **hopos-sans-marque 1.0.0** remplace hopos-sans-kali : aucune marque d'une autre distribution (remplace desktop-base).
- **hopos-radar** : ne dépend plus de paquets Kali (les outils viennent de hopos-outils).
- **Terminal** : configuration zsh propre à hopOS (historique, complétion, suggestions, coloration) ; zsh par défaut.
- **hopos-gnome 1.0.5** : dossiers d'applications et dock pointent vers les lanceurs d'outils hopOS.
- **hopos-identite 2.2.7**, **hopos-console 2.2.6** : identité système `ID_LIKE=debian` sur la nouvelle base ; `hopos update` met aussi à jour les outils hopos-outils.
- Les installations existantes basées sur Kali restent sur Kali ; la nouvelle base demande une réinstallation depuis l'ISO 1.0.0.

## 9 décembre 2026 — hopOS sans interface Kali

- **hopos-identite 2.2.6** : le cercle Orbite fonctionne sous GNOME (fenêtre de bureau via XWayland) et revient au démarrage, comme le son d'accueil. Les autres applications hopOS restent lancées uniquement par l'utilisateur.
- **Applications lancées uniquement par l'utilisateur** (hopos-identite 2.2.5, hopos-ia 2.0.3, hopos-radar 2.2.1, hopos-console 2.2.5) : hopAI, Radar, le HUD, Orbite, le son d'accueil et l'assistant de bienvenue ne démarrent plus à l'ouverture de session. Les lancements automatiques des anciennes versions sont retirés des comptes existants. L'assistant d'accueil reste dans la liste des applications.
- **hopos-navigateur 1.0.1** : Chrome n'affiche plus de pages blanches (accélération graphique désactivée par la politique hopOS).
- **hopos-navigateur 1.0.2** : Chrome résout les adresses comme le reste du système (résolveur DNS intégré de Chrome désactivé).
- **hopos-sans-kali 1.0.0** (nouveau) : tous les outils Kali restent installables, mais le bureau XFCE, LightDM, les thèmes, fonds d'écran et réglages Kali, Kali Tweaks et Firefox ne sont plus jamais installés. hopOS fournit lui-même `desktop-base`.
- **hopos-identite 2.2.4** : l'icône de Chromium (installé pour l'outil findomain) est masquée ; Chrome reste le seul navigateur visible.
- **ISO** : construite directement sans interface Kali (liste explicite des outils de kali-linux-everything, sans ses fonds d'écran).

## 8 décembre 2026 — hopOS 1.0.0, première version officielle

- **hopos-gnome 1.0.4** : `hopos-gnome retirer-xfce` retire bien XFCE (Kali marque son bureau XFCE comme protégé, il faut l'autoriser explicitement).
- **Numérotation** : hopOS repart à **1.0.0**, première ISO officielle (`hopOS-1.0.0-amd64.iso`). Le numéro affiché passe à 1.0.0 partout : démarrage, écran de chargement, « À propos », guides, installateur.
- **hopos-navigateur 1.0.0** (nouveau) : **Google Chrome** remplace Firefox et devient le navigateur par défaut. Dépôt officiel de Google, clé vérifiée par son empreinte. Règles hopOS : télémétrie coupée, WebRTC limité (pas de fuite d'adresse locale), DNS de hopOS respecté, signets de sécurité. `sudo hopos-navigateur installer` installe Chrome, retire Firefox sans emporter d'autre paquet et règle Chrome par défaut.
- **hopos-console 2.2.4** : navigateur jetable (`hopos browser`, avec ou sans Tor), portail Wi-Fi et contrôle anti-fuite passent sur Chrome ; captures de preuve avec l'outil de capture de GNOME, bandeau aux couleurs hopOS.
- **hopos-ia 2.0.2** : hopAI ouvre les applications GNOME (Fichiers, Éditeur de texte, Paramètres, Moniteur système) et Chrome ; ses fenêtres de terminal s'ouvrent dans le terminal GNOME.
- **hopos-identite 2.2.3** : applications web (Figma, Notion, Penpot) dans des fenêtres Chrome dédiées ; version 1.0.0 affichée.
- **hopos-applications 1.2.2** : version 1.0.0 dans « À propos ».
- **hopos-gnome 1.0.3** : Chrome dans le dock ; `hopos-gnome retirer-xfce --oui` pour la construction de l'ISO ; dépend de gnome-screenshot.
- **ISO** : construite directement avec GNOME et Chrome, sans XFCE ni Firefox. `sudo ./build.sh --actualiser` met à jour un système déjà construit sans tout retélécharger.

## 8 décembre 2026 — Bureau GNOME hopOS

- **Plus rien de visible de Kali, hors des paquets** :
  - **hopos-identite 2.2.2** : les raccourcis vers les sites de Kali (dont NetHunter) et ses utilitaires propres (mode undercover, BackTrack, Halloween, HiDPI, Kali Tweaks) sont masqués ; le dragon des menus est remplacé par le symbole hopOS ; les fonds d'écran Kali disparaissent des Paramètres GNOME (un fond « hopOS » les remplace) ; Firefox n'ouvre plus la page d'accueil de Kali ; une machine nommée « kali » est renommée « hopos ».
  - **hopos-console 2.2.3** : nouvelle invite du terminal hopOS (`utilisateur@machine  dossier`, puis `❯` à la ligne), en bleu et vert, à la place de l'invite de Kali (`┌──(…㉿…)`). Le segment de mode passe aux couleurs hopOS : vert au calme, bleu en mission, rouge en alerte.
  - **hopos-gnome 1.0.2** : les quelque 500 outils de sécurité sont rangés dans 11 dossiers en français de la grille d'applications (Reconnaissance, Analyse web, Exploitation, Mots de passe et identifiants, Sans fil, Forensique…).
- **hopos-gnome 1.0.1** : écran de connexion et de verrouillage en **blanc**, à la demande de l'utilisateur. Fond blanc avec les courbes hopOS, logo hopOS en bleu nuit, textes en bleu nuit, champ du mot de passe blanc, bouton « Se connecter » bleu hopOS, erreurs en rouge. Les couleurs sombres imposées par Kali sont remplacées.
- **hopos-gnome 1.0.0** (nouveau) : hopOS passe de XFCE à GNOME.
  - **Écran de connexion (GDM)** : fond bleu nuit avec les courbes hopOS, logo hopOS blanc, bouton « Se connecter » bleu hopOS. L'écran de verrouillage a le même fond.
  - **Démarrage** : Plymouth est activé (`splash`) avec le logo hopOS.
  - **Bureau** : fond hopOS, thème clair avec accent bleu, polices IBM Plex, dock en bas (applications hopOS, terminal, fichiers, Firefox, Burp Suite, Metasploit, Wireshark). La touche Super ouvre la vue d'ensemble et toutes les applications, Kali comprises.
  - **Terminal** : fond noir, palette hopOS, police IBM Plex Mono.
  - **Raccourcis** : Super+Espace (hopAI), Maj+Super+Échap (panique), Super+Impr (preuve), Super+R (Radar), Ctrl+Super+H (aide-mémoire), Ctrl+Alt+T (terminal). Le changement de disposition du clavier passe sur Super+I.
  - `sudo hopos-gnome retirer-xfce` désinstalle l'ancien bureau XFCE de Kali et LightDM. apt affiche la liste et demande confirmation.
- **hopos-console 2.2.2** : nouvelle commande `hopos-terminal`, qui ouvre le terminal du bureau (GNOME ou XFCE). Les modes calme, mission et alerte changent aussi le fond d'écran sous GNOME. Le mode présentation coupe aussi les notifications GNOME. Le panneau Conky n'est plus lancé sous GNOME.
- **hopos-applications 1.2.1**, **hopos-ia 2.0.1** et **hopos-identite 2.2.1** : les fenêtres de terminal (connexion de hopAI, profil réseau, missions, Claude Code) s'ouvrent dans le terminal du bureau. Elles ne dépendent plus de xfce4-terminal.
- **ISO** : la prochaine construction installe GNOME à la place de XFCE.

## 8 décembre 2026 — Démarrage aux couleurs de hopOS

- **hopos-identite 2.2.0** : le logo hopOS remplace les cercles au démarrage.
  - **Écran de chargement (Plymouth)** : fond blanc, logo hopOS, le nom de version en vert, barre de progression bleue. Le code de chiffrement se saisit en bleu, les erreurs s'affichent en rouge.
  - **Menu GRUB du système installé** : fond blanc avec le logo, entrées en bleu nuit, entrée sélectionnée en bleu sur fond bleu clair, compte à rebours en vert.
  - La mise à jour applique elle-même le nouveau thème (GRUB et Plymouth).
- **ISO** : le menu de démarrage de la clé (UEFI et BIOS) et la bannière de l'installateur utilisent aussi le logo et ces couleurs.

## 7 décembre 2026 — Correctif de l'installation du thème

- **hopos-identite 2.1.1** : `hopos-rebrand` ne détourne plus un fichier déjà détourné par un autre paquet (par exemple le menu Whisker, déjà modifié par le thème Kali). Avant ce correctif, l'installation du paquet pouvait échouer.

## 7 décembre 2026 — HopeOS devient hopOS

Le nom « HopeOS » était déjà utilisé par un autre système. Le système s'appelle désormais **hopOS**, partout :

- **Paquets** : `hopeos-*` deviennent `hopos-*` (`hopos-radar`, `hopos-console`, `hopos-ia`, `hopos-applications`, `hopos-identite`).
- **Console** : la commande `hope` devient `hopos` (`sudo hopos update`, `hopos vpn list`…). Les commandes `hopeos-*` deviennent `hopos-*`.
- **Assistant** : HopeAI devient **hopAI** (commande `hopai`). Mot d'activation : « hopOS », ou « hopOS ».
- **Dépôts** : code source sur <https://github.com/billy71-hope/hopos>, mises à jour sur <https://billy71-hope.github.io/hopos-updates>. La clé de signature reste la même (même empreinte), elle porte maintenant le nom « hopOS Archive Signing Key ».
- Les entrées plus anciennes ci-dessous ont été réécrites avec les nouveaux noms.

## 7 décembre 2026 — Nouveau bureau et refonte de l'interface

- **hopos-identite 2.1.0** : nouveau bureau en blanc, bleu, vert et rouge.
  - Barre du haut : hopOS, Applications, Missions, menu Outils Kali, pastilles d'état (mission, VPN, coupe-circuit), heure.
  - Dock en bas, cercle des applications hopOS qui tourne au centre du bureau, panneau d'état à droite.
  - Touche **Super** : toutes les applications en plein écran, avec recherche.
  - Nouveaux fonds d'écran à courbes de niveau, terminal noir, thème clair, icônes bleues, police IBM Plex.
  - Commande `hopos-bureau` pour appliquer ce bureau sur un poste déjà installé (l'ancienne configuration est sauvegardée).
- **hopos-applications 1.2.0** : refonte claire de toutes les applications.
  - Navigation latérale et bandeau d'état commun (mission, profil réseau, VPN, coupe-circuit).
  - Titres en casse normale, contraste vérifié (WCAG AA).
- **hopos-radar 2.2.0** :
  - Radar, Sentinelle, Wi-Fi, Web, Trafic et Arsenal adoptent le même style ; le logo du thème Kali n'apparaît plus dans l'en-tête.
  - Correction : le message d'erreur s'affiche quand le service est injoignable (il était perdu).
- **hopos-console 2.2.1** : couleurs des modes alignées sur la palette (vert calme, bleu mission, rouge alerte).

## 7 décembre 2026 — VPN

- **hopos-console 2.2.0** : commande `hopos vpn` (list, import, up, down, delete, auto) pour OpenVPN et WireGuard via NetworkManager. Connexions importées au nom de l'utilisateur (connexion et déconnexion sans mot de passe) ; fichiers OpenVPN exécutant des programmes refusés. Coupe-circuit automatique à la connexion d'un VPN (script NetworkManager). Script d'installation d'un serveur WireGuard personnel (`/usr/share/hopos/vpn/installer-serveur-wireguard.sh`) : NAT nftables, DNS privé Unbound, ajout d'appareils, QR code.
- **hopos-applications 1.1.0** : onglet **VPN** dans Anonymat (import par fichier ou glisser-déposer, connexion, suppression, coupe-circuit automatique, accès au guide du serveur).
- **hopos-identite 2.0.5** : guide « Monter son serveur VPN WireGuard » et section VPN du guide d'utilisation.

## hopos-identite 2.0.4 — 7 décembre 2026

- Guide d'utilisation : section « Mettre à jour hopOS » complète (étapes de `hopos update`, interface graphique, toutes les commandes, provenance et signature, fréquence, mode live, résolution des problèmes).

## 7 décembre 2026 — applications graphiques et mises à jour actives

- **hopos-applications 1.0.0** (nouveau) : cinq applications graphiques pour toute la console `hopos`.
  - **Missions** : création et ouverture de missions (coffre chiffré), fiche, notes par hôte, galerie de preuves, identifiants (jamais affichés, copie 30 s), checklists à cocher, contrôle de périmètre, scans planifiés, cartographie, labos d'entraînement.
  - **Bouclier** : état de sécurité, bouton panique, coupe-circuit VPN/Tor, USBGuard, antivirus temps réel, verrouillage par proximité, journal scellé (FSS), durcissement.
  - **Anonymat** : profils réseau, contrôle anti-fuite, mode furtif, déguisement d'empreinte, rotation d'identité, DNS chiffré, navigateur jetable, portail captif, nettoyage des métadonnées par glisser-déposer.
  - **Coffres** : créer, ouvrir, parcourir, fermer, détruire (confirmation par saisie du nom).
  - **Centre de contrôle** : lanceur de toutes les applications hopOS, modes, présentation, sons, mises à jour, déverrouillage facial, connexion de hopAI.
  - Actions système via `pkexec` et `hopos-gui-admin` : liste fermée d'actions, arguments validés un par un, aucun shell, utilisateur imposé (celui qui appelle).
- **hopos-console 2.1.0** : `hopos update` sans terminal s'arrête si AIDE signale des fichiers modifiés (auparavant, ces modifications étaient validées sans confirmation).
- **hopos-radar 2.1.1** : le socle graphique accepte des feuilles de style complémentaires.
- **hopos-identite 2.0.3** : dépôt de mises à jour **public et activé** par défaut (toujours signé et limité aux paquets `hopos-*`).

## hopos-identite 2.0.2 — 6 décembre 2026

- Source de mises à jour désactivée par défaut (`Enabled: no`) : le dépôt est privé, le transport (jeton client) reste à configurer. Les paquets restent installés dans l'ISO.

## hopos-radar 2.1.0 — 6 décembre 2026

- **Arsenal** : console d'attaque graphique pour pentest autorisé (énumération, force brute Hydra, audit web Nikto/Nuclei/gobuster/WPScan/sqlmap, cassage de mots de passe John/hashcat). Chaque action est bornée au périmètre de la mission (`hopos scope`) ou exige une attestation. Journalisation complète.

## hopos-identite 2.0.1 — 6 décembre 2026

- Ajout du dépôt de mises à jour signé (`https://billy71-hope.github.io/hopos-updates`), de sa clé publique et d'un épinglage APT : ce dépôt ne peut fournir que les paquets `hopos-*`.

## 2.0.0 — 6 décembre 2026

- **hopos-radar** : Radar (carte et vulnérabilités), Sentinelle (détection d'attaques), Radar Wi-Fi, Radar Web, Trafic (analyseur de paquets).
- **hopos-console** : console `hopos`, durcissement, panique, anonymat, missions, déverrouillage facial.
- **hopos-ia** : l'assistant hopAI devient hopAI (mot d'activation « hopOS »).
- **hopos-identite** : identité hopOS, thèmes, accueil, rebranding automatique.

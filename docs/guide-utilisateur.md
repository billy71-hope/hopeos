# Guide d'utilisation de hopOS 1.0.0

> **En bref** : hopOS est un système pour tests d'intrusion autorisés, distribution indépendante basée sur Debian. Il ajoute un assistant vocal (hopAI), des applications graphiques pour chaque fonction de sécurité et un poste durci par défaut. Ce guide vous accompagne du premier démarrage aux usages avancés, sans ligne de commande obligatoire.

**Sommaire**

1. [Premier démarrage](#1-premier-demarrage)
2. [Le bureau et les raccourcis](#2-le-bureau-et-les-raccourcis)
3. [Le Centre de contrôle](#3-le-centre-de-controle)
4. [hopAI, l'assistant](#4-hopai-lassistant)
5. [Mener une mission de pentest](#5-mener-une-mission-de-pentest)
6. [Outils réseau : Radar, Arsenal, Sentinelle, Wi-Fi, Web, Trafic](#6-outils-reseau)
7. [Protéger le poste : Bouclier](#7-proteger-le-poste-bouclier)
8. [Rester discret : Anonymat](#8-rester-discret-anonymat)
9. [Ranger ses secrets : Coffres](#9-ranger-ses-secrets-coffres)
10. [Mettre à jour hopOS](#10-mettre-a-jour-hopos)
11. [Dépannage](#11-depannage)
12. [Cadre légal et bonnes pratiques](#12-cadre-legal-et-bonnes-pratiques)

---

## 1. Premier démarrage

### Live USB ou installation ?

| Mode | Pour quoi faire | Ce qui est conservé |
|---|---|---|
| **Live** (clé USB) | Essayer, intervenir ponctuellement | Rien : tout disparaît à l'extinction |
| **Installé** | Poste de travail au quotidien | Tout, sur un disque **chiffré** |

Pour installer : au menu de démarrage, choisissez **Installer hopOS**, puis suivez l'installateur graphique. Choisissez un **code de chiffrement long** (une phrase de plusieurs mots) : il est demandé à chaque démarrage, et sans lui le disque est illisible, y compris pour vous.

### L'assistant de bienvenue

Au premier démarrage, une fenêtre vous propose quatre étapes, toutes facultatives et refaisables plus tard (menu → **Bienvenue dans hopOS**) :

1. **Déverrouillage facial** : votre visage déverrouille l'écran de session, jamais `sudo` ni le disque.
2. **Connexion de hopAI** à votre abonnement Claude.
3. **Profil réseau** : maison, public ou client (voir [section 8](#8-rester-discret-anonymat)).
4. **Première mission** (voir [section 5](#5-mener-une-mission-de-pentest)).

> **Mot de passe administrateur** : certaines actions (pare-feu, mises à jour, profils réseau) demandent votre mot de passe dans une petite fenêtre. C'est normal : hopOS ne modifie jamais le système sans votre accord.

---

## 2. Le bureau et les raccourcis

Le bureau se compose de cinq zones :

| Zone | Rôle |
|---|---|
| **Barre du haut** | **hopOS** (Centre de contrôle), **Applications**, **Missions**, **Outils** (outils de sécurité classés par étape d'attaque), puis les pastilles d'état, le son, la batterie et l'heure |
| **Pastilles d'état** | **Bleu** : mission en cours. **Vert** : VPN connecté (et coupe-circuit). **Rouge** : sans VPN pendant une mission ou sur un réseau public. Un clic ouvre le Centre de contrôle |
| **Cercle des applications** (centre) | Les applications hopOS tournent lentement autour du cercle : survolez pour lire le nom, cliquez pour ouvrir. Au clavier : flèches puis Entrée |
| **Panneau d'état** (à droite) | Système, opérations, défense : **vert** = protégé, **rouge** = inactif ou exposé |
| **Dock** (en bas) | Applications épinglées et fenêtres ouvertes ; le premier bouton affiche toutes les applications |

Appuyez sur **Super** pour afficher **toutes les applications** (hopOS, outils de sécurité et bureau) en plein écran : tapez quelques lettres pour filtrer, Entrée pour ouvrir, Super ou Échap pour fermer.

Appuyez sur **Ctrl + H** à tout moment pour afficher l'aide-mémoire des raccourcis.

| Raccourci | Action |
|---|---|
| **Super** | Toutes les applications |
| **Ctrl + Alt + T** | Terminal |
| **Ctrl + Alt + L** | Verrouiller l'écran |
| **Super + Espace** | Parler à hopAI (ou l'interrompre) |
| **Super + Impr** | Capture de preuve annotée (mission ouverte) |
| **Super + M** / **Super + C** | Mode mission (bleu) / mode calme (vert) |
| **Super + Maj + Échap** | **Bouton panique** |
| **Ctrl + H** | Aide-mémoire des raccourcis |

**Les trois modes** changent le fond d'écran et les couleurs du panneau d'état, pour savoir d'un coup d'œil où vous en êtes :

- **Calme** (vert) : usage normal ;
- **Mission** (bleu) : une mission est ouverte ;
- **Alerte** (rouge) : après une panique ou une alerte de sécurité.

**Poste mis à jour depuis une ancienne version ?** Lancez `hopos-bureau` dans un terminal pour passer au nouveau bureau ; votre ancienne configuration est sauvegardée dans `~/.config/hopos/`.

---

## 3. Le Centre de contrôle

Menu → **Centre de contrôle hopOS**. C'est le point d'entrée de tout hopOS :

| Onglet | Contenu |
|---|---|
| **Applications** | Toutes les applications hopOS, classées par usage : un clic pour lancer |
| **Apparence** | Mode calme / mission / alerte, **mode présentation**, sons, HUD |
| **Mises à jour** | Rechercher, tout mettre à jour (voir [section 10](#10-mettre-a-jour-hopos)) |
| **Accès et hopAI** | Connexion de hopAI, enregistrement ou suppression du visage |

> **Mode présentation** : avant un partage d'écran ou une démonstration, activez-le. Les adresses IP, MAC, noms d'hôtes et e-mails sont alors masqués partout (applications, HUD, terminal, hopAI).

---

## 4. hopAI, l'assistant

hopAI répond à la voix et au texte, et connaît votre poste : état de sécurité, mission en cours, réseau.

- **Parler** : dites « **hopOS**, … » ou appuyez sur **Super + Espace**. Pendant 8 secondes après une réponse, continuez sans redire « hopOS ».
- **Connexion** : Centre de contrôle → **Accès et hopAI** → **Se connecter**. Le navigateur s'ouvre ; connectez-vous avec votre compte claude.ai (Pro ou Max), puis collez le jeton affiché. Aucune facturation à l'usage.
- **Nouvelle conversation** : même onglet → **Nouvelle conversation**.
- **Sécurité** : hopAI lit librement l'état du poste, mais **toute commande qui modifie quelque chose vous est soumise** avant exécution.

> Si hopAI indique « jeton expiré », reconnectez-vous depuis le Centre de contrôle (Anthropic peut révoquer un jeton après un changement de mot de passe).

---

## 5. Mener une mission de pentest

Application **hopOS Missions**. Une mission, c'est un **coffre chiffré** qui contient tout ce qui concerne un client, avec un **périmètre** et une **fenêtre horaire** autorisés. Arsenal, Radar et les scans planifiés **refusent** toute cible hors périmètre ou hors fenêtre.

### Créer une mission

1. Onglet **Mission** → **Nouvelle mission**.
2. Renseignez le nom (ex. `acme-2026-12`), le client, le **périmètre** (ex. `10.0.0.0/24, intranet.acme.fr`) et la fenêtre (début et fin, au format `AAAA-MM-JJ HH:MM`).
3. Choisissez le **mot de passe du coffre** dans la fenêtre qui s'ouvre (deux fois).

Le mode passe en bleu : la mission est **active**. Fermez-la en fin de journée (**Fermer et chiffrer**) ; rouvrez-la avec **Activer**.

### Au quotidien

| Onglet | Usage |
|---|---|
| **Hôtes** | Une note horodatée par machine (« port 445 ouvert, SMBv1 actif… ») |
| **Preuves** | **Capturer** (zone ou écran entier) : l'image est annotée (mission, date, poste) et son empreinte SHA-256 est consignée dans le journal infalsifiable |
| **Identifiants** | Comptes découverts. Les secrets ne sont **jamais affichés** : « Copier » les place 30 secondes dans le presse-papiers |
| **Checklists** | Méthodologies Web (OWASP), Active Directory, Wi-Fi, mobile, OSINT, à cocher au fil de l'eau |
| **Opérations** | Vérifier qu'une commande respecte le périmètre, planifier un scan dans la fenêtre, générer la carte du réseau, lancer un **labo d'entraînement** |

> **Labos d'entraînement** (DVWA, Juice Shop, WebGoat) : applications volontairement vulnérables, isolées et accessibles **uniquement depuis votre poste** (127.0.0.1). Idéal pour s'exercer sans risque.

---

## 6. Outils réseau

| Application | Ce qu'elle fait |
|---|---|
| **Radar** | Découvre les appareils du réseau, les cartographie et liste leurs vulnérabilités avec une note de A à E. Un audit est autorisé **une fois par réseau**, après confirmation |
| **Arsenal** | Console d'attaque graphique : énumération, force brute (Hydra), audit web (Nikto, Nuclei, gobuster, WPScan, sqlmap), mots de passe (John, hashcat). Chaque action est bornée au périmètre de la mission |
| **Sentinelle** | Surveillance défensive : usurpation ARP, faux serveur DHCP, scans, nouveaux appareils |
| **Radar Wi-Fi** | Audit passif des réseaux sans fil à portée (chiffrement, WPS, signal) |
| **Radar Web** | Audit non destructif d'un site : TLS, en-têtes de sécurité, fichiers exposés |
| **Trafic** | Analyseur de paquets (moteur Wireshark) avec filtres simples et statistiques |

Guides détaillés : `radar.md`, `arsenal.md` et `outils-reseau.md` dans `/usr/share/doc/hopos/`.

---

## 7. Protéger le poste : Bouclier

Application **hopOS Bouclier**.

- **État** : toutes les protections (pare-feu, coupe-circuit, USBGuard, intégrité, antivirus…) en un coup d'œil, avec le **bouton panique**.
- **Bouton panique** (ou **Super + Maj + Échap**) : vide le presse-papiers, ferme tous les coffres, purge les clés SSH/GPG, coupe le réseau et le Wi-Fi, verrouille l'écran. **Rétablir le réseau** remet la connexion. **Panique + extinction** éteint aussi le PC.
- **Coupe-circuit** : bloque tout trafic hors VPN ou Tor. Si le tunnel tombe, rien ne sort en clair.
- **USB** : les nouveaux périphériques sont **bloqués** jusqu'à autorisation (protection contre les clés piégées et faux claviers). Autorisez-les ici.
- **Surveillance** : antivirus temps réel, verrouillage quand votre téléphone s'éloigne, **journal infalsifiable** (chaque entrée est liée à la précédente : une modification est détectable), et **durcissement** du système en un clic.

---

## 8. Rester discret : Anonymat

Application **hopOS Anonymat**.

### Choisir le bon profil réseau

| Profil | Quand | Effet |
|---|---|---|
| **Maison** | Réseau de confiance | DNS chiffré, mises à jour actives |
| **Public** | Hôtel, gare, café | Furtif + DNS chiffré + **coupe-circuit VPN** |
| **Client** | Chez un client, en mission | Furtif, DNS local, poste **déguisé en PC Windows** |

### VPN

Un VPN chiffre tout votre trafic jusqu'à un serveur de confiance : indispensable sur un Wi-Fi public.

1. Procurez-vous un fichier de configuration : chez un **fournisseur** (Mullvad, Proton, IVPN…), ou sur **votre propre serveur** grâce au guide [Monter son serveur VPN WireGuard](vpn-wireguard-serveur.html) (script d'installation fourni).
2. **Anonymat → VPN** : donnez un nom, puis **Choisir un fichier** (ou glissez-déposez un `.conf` WireGuard ou un `.ovpn` OpenVPN). Votre mot de passe est demandé une seule fois.
3. **Connecter** / **Déconnecter** à volonté, sans mot de passe.
4. Activez **Coupe-circuit automatique** : dès que le VPN se connecte, tout trafic hors tunnel est bloqué ; si le VPN tombe, rien ne sort en clair.
5. Vérifiez avec l'onglet **Anti-fuite**.

| Commande | Effet |
|---|---|
| `hopos vpn list` | Vos VPN et leur état |
| `sudo hopos vpn import --file fichier.conf --name maison` | Importer un VPN |
| `hopos vpn up maison` / `hopos vpn down maison` | Connecter / déconnecter |
| `sudo hopos vpn auto on` | Coupe-circuit automatique |
| `hopos vpn delete maison` | Supprimer un VPN |

> Par sécurité, hopOS **refuse** les fichiers OpenVPN qui demandent d'exécuter des programmes (`up`, `down`, `script-security`…) : un fichier piégé ne peut rien lancer sur votre poste.

### Les autres outils

- **Anti-fuite** : vérifie IP, DNS, IPv6, adresse MAC, WebRTC, mDNS, nom d'hôte. Tout doit être vert avant une intervention sensible.
- **Identité** : mode furtif, **nouvelle identité** (MAC + nom d'hôte) à la demande ou à intervalle régulier, déguisement en Windows / imprimante / iPhone / Linux.
- **Navigateur jetable** : profil neuf en mémoire, détruit à la fermeture ; option **via Tor**.
- **Portail captif** : se connecter au Wi-Fi d'un hôtel sans fuite vers des services tiers.
- **Métadonnées** : **glissez-déposez** photos, PDF ou documents pour en retirer auteur, GPS, logiciel et dates avant de les envoyer.

---

## 9. Ranger ses secrets : Coffres

Application **hopOS Coffres**. Un coffre est un dossier **chiffré** (AES-256-GCM).

1. **Créer** : donnez un nom, puis un mot de passe long.
2. **Ouvrir** : le dossier apparaît dans `~/Missions/<nom>` ; **Parcourir** l'ouvre dans le gestionnaire de fichiers.
3. **Fermer** : le contenu redevient illisible. Les coffres se ferment aussi **seuls après 60 minutes** d'inactivité, et lors d'une panique.
4. **Détruire** : irréversible. Il faut retaper le nom du coffre ; même avec le mot de passe, le contenu devient alors irrécupérable.

> **Sans mot de passe, aucune récupération n'est possible.** Notez-le dans un gestionnaire de mots de passe.

---

## 10. Mettre à jour hopOS

> **À retenir** : une seule action met **tout** à jour, en sécurité : Centre de contrôle → **Mises à jour** → **Tout mettre à jour**, ou `sudo hopos update` dans un terminal. Faites-le **au moins une fois par semaine**, hors mission, PC branché.

### Ce qui est mis à jour

`hopos update` enchaîne 7 étapes, toujours dans cet ordre :

| Étape | Contenu |
|---|---|
| 1. Contrôle d'intégrité **avant** | AIDE vérifie qu'aucun fichier système n'a été modifié à votre insu. En cas d'anomalie, la mise à jour s'arrête |
| 2. Système et outils | Noyau, bureau, outils de sécurité Debian, **outils hopos-outils** (Metasploit, Burp Suite, nuclei…) **et applications hopOS** (`hopos-*`) |
| 3. Claude Code | Le moteur de hopAI |
| 4. Outils OSINT | Outils Python installés hors dépôts (Sherlock, Maigret, Holehe…) |
| 5. Antivirus | Nouvelles signatures ClamAV |
| 6. Outils GitHub | Nouvelles versions **signalées** seulement (OpenSnitch, PhoneInfoga…) : elles ne sont jamais installées sans vérification de leur empreinte |
| 7. Nouvelle base d'intégrité | Recalculée après la mise à jour, pour éviter les fausses alertes |

Un **rapport** s'affiche à la fin, et une notification indique si un redémarrage est nécessaire.

### Avec l'interface graphique

1. Menu → **Centre de contrôle hopOS** → onglet **Mises à jour**.
2. **Rechercher** : nombre de mises à jour disponibles, dont celles de **sécurité**, date de la dernière mise à jour et versions des outils GitHub. Rien n'est modifié.
3. **Tout mettre à jour** : saisissez votre mot de passe. La progression s'affiche en direct ; vous pouvez fermer la fenêtre, la mise à jour continue.
4. Si le rapport indique **Redémarrage : NÉCESSAIRE**, redémarrez dès que possible.

### En ligne de commande

| Commande | Effet |
|---|---|
| `hopos update --check` | Voir ce qui est disponible (lecture seule, sans mot de passe) |
| `sudo hopos update` | **Tout mettre à jour** (méthode recommandée) |
| `sudo hopos update --force` | Mettre à jour malgré une mission ouverte ou le profil client (voir plus bas) |
| `sudo hopos update --skip-aide` | Sans contrôle d'intégrité préalable : **déconseillé**, uniquement si AIDE est en panne |
| `apt list --upgradable` | Liste détaillée des paquets à mettre à jour |
| `dpkg -l 'hopos-*'` | Versions installées des applications hopOS |
| `apt policy hopos-applications` | Version installée et version disponible d'un paquet hopOS |
| `sudo apt update && sudo apt install --only-upgrade 'hopos-*'` | Mettre à jour **seulement** les applications hopOS (rapide) |
| `ls -l /var/lib/hopos/last-update` | Date de la dernière mise à jour complète (date affichée du fichier) |
| `[ -f /var/run/reboot-required ] && echo "Redémarrage nécessaire"` | Savoir s'il faut redémarrer |
| `sudo tail -n 20 /var/log/hopos/journal.jsonl` | Historique des mises à jour (début, fin, rapport) dans le journal infalsifiable |

> Préférez toujours `sudo hopos update` à un simple `sudo apt upgrade` : il ajoute le contrôle d'intégrité, l'assistant, l'antivirus, les outils hors dépôts et la nouvelle base d'intégrité.

### D'où viennent les mises à jour

- **Système et outils** : dépôts officiels de Debian, signés par Debian (dont les mises à jour de sécurité). Les outils hors Debian viennent de leurs auteurs, à des versions et empreintes fixées par le paquet signé `hopos-outils` ; Metasploit et Kismet viennent des dépôts signés de leurs éditeurs.
- **Applications hopOS** : dépôt public **signé** <https://billy71-hope.github.io/hopos-updates>. Empreinte de sa clé : `D9F6 7454 5EE7 8C28 298E 161B 6D85 B2BB A5AC 95D6`.
- Ce dépôt est **limité aux paquets `hopos-*`** (`/etc/apt/preferences.d/hopos`) : même compromis, il ne pourrait pas remplacer un composant du système (noyau, `sudo`, SSH…).
- Après chaque mise à jour, l'identité hopOS (logo, thèmes, écran de démarrage) est **réappliquée automatiquement**.

### Quand et comment

- **Fréquence** : une fois par semaine au minimum ; **immédiatement** si « Rechercher » signale des mises à jour de sécurité. Le HUD affiche un rappel après **7 jours** sans mise à jour.
- **Durée** : de quelques minutes à plus d'une heure (surtout lors d'un nouveau noyau ou d'une grosse mise à jour d'outils).
- **Conditions** : PC **branché**, connexion stable, au moins **10 Go libres** (`df -h /`).
- **Pendant une mission ou en profil client, les mises à jour sont bloquées** : le trafic vers les serveurs de mise à jour peut révéler votre présence sur le réseau du client. Mettez à jour chez vous (profil **maison**), ou forcez en connaissance de cause.

### Mode live (clé USB)

En mode live, **tout est effacé à l'extinction**, mises à jour comprises. Pour garder un système à jour, **installez hopOS** sur le disque, ou recréez la clé avec une ISO récente.

### Si une mise à jour pose problème

| Message ou situation | Que faire |
|---|---|
| « Mise à jour bloquée (profil client / mission) » | Passez en profil **maison** (application Anonymat) ou utilisez `--force` |
| AIDE signale des **fichiers modifiés** | Lisez la liste. Si les modifications viennent de vous (installation, configuration), relancez `sudo hopos update` **dans un terminal** et confirmez. Sinon, n'allez pas plus loin et examinez le poste : c'est peut-être une compromission |
| « Impossible de verrouiller /var/lib/dpkg » | Une autre installation est en cours : attendez qu'elle se termine, puis relancez |
| « dpkg a été interrompu » (coupure pendant la mise à jour) | `sudo dpkg --configure -a`, puis `sudo hopos update` |
| Paquets « cassés » ou dépendances non satisfaites | `sudo apt -f install`, puis `sudo hopos update` |
| Erreur de **signature** (`NO_PUBKEY`, `EXPKEYSIG`) | Ne contournez **jamais** la vérification. Vérifiez la date du PC (`date`), puis réinstallez la clé : `sudo apt install --reinstall hopos-identite` |
| « Espace disque insuffisant » | `sudo apt clean`, videz la corbeille et les téléchargements, puis relancez |
| Plus de réseau | Vérifiez le coupe-circuit (Bouclier) et le profil réseau (Anonymat) |
| Le système ne démarre plus après un nouveau noyau | Au menu de démarrage, **Options avancées** → choisissez le noyau précédent |

---

## 11. Dépannage

| Problème | Solution |
|---|---|
| « Autorisation annulée » | La fenêtre de mot de passe a été fermée : relancez l'action |
| Plus de réseau après une panique | Bouclier → **Rétablir le réseau** |
| Plus de réseau après la déconnexion du VPN | C'est le coupe-circuit qui vous protège : reconnectez le VPN, ou Bouclier → **Coupe-circuit** → **Désactiver** |
| Le VPN ne se connecte pas | Vérifiez que le serveur est joignable (port UDP ouvert) ; voir le dépannage du [guide du serveur WireGuard](vpn-wireguard-serveur.html#10-depannage) |
| Plus de réseau en profil **public** | Le coupe-circuit bloque tout tant que le VPN n'est pas connecté : connectez le VPN, ou passez en profil **maison** |
| Une clé USB n'est pas reconnue | Bouclier → **USB** → **Autoriser** |
| « Aucune mission ouverte » | Missions → **Activer** la mission (mot de passe du coffre) |
| hopAI ne répond plus | Centre de contrôle → **Accès et hopAI** → vérifiez l'état, reconnectez-vous |
| Le visage n'est plus reconnu | Centre de contrôle → **Supprimer**, puis **Enregistrer mon visage** sous un bon éclairage |
| Mise à jour impossible | Voir [Si une mise à jour pose problème](#si-une-mise-a-jour-pose-probleme) |

Toutes les fonctions existent aussi en ligne de commande : `hopos --help`.

---

## 12. Cadre légal et bonnes pratiques

- **N'auditez que ce que vous êtes autorisé à auditer**, par écrit (contrat, lettre de mission). Un test d'intrusion sans autorisation est un délit.
- Renseignez **toujours** un périmètre et une fenêtre précis : hopOS vous protège des erreurs de cible, pas des oublis contractuels.
- **Fermez** vos missions et coffres en fin de journée, et **activez le mode présentation** avant tout partage d'écran.
- Sauvegardez vos coffres (fichiers chiffrés de `~/Missions/.coffres`) sur un support externe.
- Mettez à jour **au moins une fois par semaine**, hors mission.

---

**Pour aller plus loin** : la documentation complète se trouve dans `/usr/share/doc/hopos/` (`README.md`, `guide-hopos.md`, `radar.md`, `arsenal.md`, `outils-reseau.md`, `vpn-wireguard-serveur.html`). Bonne utilisation de hopOS !

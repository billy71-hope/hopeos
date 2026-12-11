# Outils réseau et cybersécurité de hopOS

## Résumé

hopOS fournit cinq outils graphiques qui partagent le même design et le même moteur. Ils servent aux **pentesters**, aux **analystes SOC** et aux **administrateurs réseau**.

| Outil | Commande | Raccourci | Rôle | Droits |
|---|---|---|---|---|
| **Radar** | `hopos-radar` | Super+R | Cartographie, ports ouverts et vulnérabilités du réseau | Service système |
| **Sentinelle** | `hopos-sentinelle` | Maj+Super+S | Surveillance continue et détection d'attaques | Service système |
| **Radar Wi-Fi** | `hopos-wifi` | Maj+Super+W | Réseaux sans fil alentour et leur sécurité | Utilisateur |
| **Radar Web** | `hopos-web` | Maj+Super+B | Audit non destructif d'un site web | Utilisateur |
| **Trafic** | `hopos-trafic` | Maj+Super+T | Capture et analyse de paquets (moteur Wireshark) | Groupe `wireshark` |

## Sentinelle : surveillance défensive

Sentinelle tourne **en permanence** dans le service `hopos-radar`, même sans session ouverte. Elle écoute **passivement** (ARP, DHCP et connexions entrantes vers le poste) et n'émet aucun paquet.

| Détection | Gravité | Exemple d'attaque |
|---|---|---|
| Usurpation ARP de la passerelle | Critique | bettercap, ettercap (homme du milieu) |
| Serveur DHCP pirate | Critique | Faux DHCP qui impose une fausse passerelle ou de faux DNS |
| Conflit ARP sur un hôte | Haute | Usurpation d'une machine du réseau |
| Une MAC qui revendique de nombreuses IP | Haute | Empoisonnement ARP de masse |
| Scan de ports contre ce poste | Haute | nmap, ver, logiciel malveillant |
| Balayage ARP du réseau | Moyenne | Découverte du réseau (netdiscover, arp-scan) |
| Nouvel appareil | Faible | Appareil inconnu qui rejoint le réseau |

- **Apprentissage :** les 2 minutes qui suivent chaque connexion servent à mémoriser les appareils présents.
- **Alertes :** les alertes graves déclenchent une notification. Une alerte critique ouvre automatiquement le tableau de bord.
- **Appareils :** on peut les « marquer comme connus » et les nommer.
- **Journal :** `/var/log/hopos/radar.log`.

## Radar Wi-Fi : audit des réseaux sans fil

Radar Wi-Fi lit les **balises** que les points d'accès diffusent publiquement. Il n'envoie ni désauthentification ni attaque.

- **Inventaire :** nom, BSSID, fabricant, canal, bande, puissance du signal, sécurité.
- **Constats :**
  - réseau ouvert ;
  - chiffrement WEP ;
  - WPA1/TKIP ;
  - WPS activé (attaques Reaver et Pixie Dust) ;
  - absence de PMF (802.11w) ;
  - **jumeau malveillant** : même nom diffusé chiffré et ouvert.
- **Canaux :** graphique d'occupation des bandes 2,4 et 5 GHz, avec conseil du meilleur canal.

## Radar Web : audit de site web

Une **attestation d'autorisation** est obligatoire et consignée dans `~/.local/share/hopos/web/journal.log`. L'audit envoie environ 40 requêtes GET, HEAD ou OPTIONS ordinaires, espacées : aucune injection, aucune force brute.

| Domaine | Contrôles |
|---|---|
| Chiffrement | HTTPS, validité et expiration du certificat, TLS 1.0 et 1.1 acceptés, redirection HTTP → HTTPS |
| En-têtes | HSTS, CSP, X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Cookies | Attributs Secure, HttpOnly, SameSite |
| Configuration | CORS permissif, méthodes PUT/DELETE/TRACE, listage de répertoires |
| Fuites | `.git`, `.env`, sauvegardes SQL/ZIP, phpinfo, server-status, `.DS_Store`, fichiers de dépendances |
| Logiciels | Versions divulguées, WordPress, jQuery vulnérable |
| Formulaires | Mot de passe envoyé en clair, absence de jeton anti-CSRF, contenu mixte |

Les fausses détections sont filtrées : chaque fichier trouvé est comparé à la page d'erreur du site et son contenu est vérifié.

Le rapport est exporté en HTML imprimable en PDF, avec la même charte que l'audit réseau.

## Trafic : analyseur de paquets

Trafic utilise le **moteur de dissection de Wireshark** (tshark), avec une interface en français.

- **Liste des paquets** en direct, colorée par protocole.
- **Détail complet** de chaque paquet : arbre des couches et vidage hexadécimal.
- **Filtres :**
  - filtre de **capture** BPF, par exemple `tcp port 80` ;
  - filtre d'**affichage** Wireshark, par exemple `dns.qry.name contains "bj"`, validé avant application.
- **Statistiques :** protocoles, adresses les plus actives, conversations, noms DNS demandés, sites HTTPS (SNI).
- **Alertes :**
  - identifiants transmis en clair : FTP, POP3, IMAP, SMTP, HTTP Basic ;
  - protocoles non chiffrés : Telnet, SNMP, TFTP ;
  - LLMNR et NBNS, exploitables avec Responder ;
  - balayage de ports.
- **Secrets masqués :** hopOS signale qu'un mot de passe circule en clair **sans jamais l'afficher**.
- **Fichiers :** les captures sont enregistrées au format **pcapng**, en privé (0600), dans `~/.local/share/hopos/trafic/`. On peut les ouvrir à nouveau, les exporter ou les ouvrir dans Wireshark.

## Sécurité

- **Aucun shell :** toutes les commandes reçoivent leurs arguments sous forme de liste. Les filtres et les interfaces sont validés avant usage.
- **Données hostiles :** les textes venant du réseau sont traités comme hostiles. Ils sont nettoyés, et aucun balisage n'est interprété dans l'interface (`set_use_markup(False)`). Les rapports HTML sont échappés et protégés par une CSP.
- **Privilèges limités :** les interfaces graphiques tournent sans droits root. Sentinelle tourne dans le service confiné (`CAP_NET_RAW`, `CAP_NET_ADMIN`). Le socket du service est réservé au groupe `sudo`.
- **Traçabilité :** les fichiers créés sont privés (0600) et chaque autorisation est journalisée.

## Essayer sans construire l'ISO

```sh
./essayer-outils.sh wifi        # sans droits root
./essayer-outils.sh web
./essayer-outils.sh trafic      # compte dans le groupe wireshark
sudo ./essayer-radar.sh         # service (Radar + Sentinelle), puis :
./essayer-outils.sh sentinelle
```

## Cadre légal

Ces outils ne doivent être utilisés que sur des systèmes que vous administrez, ou avec une **autorisation écrite** du propriétaire. Au Bénin, l'accès frauduleux à un système et l'interception de données sont réprimés par le **Code du numérique (loi n° 2017-20)**.

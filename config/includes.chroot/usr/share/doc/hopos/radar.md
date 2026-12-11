# hopOS Radar — cartographie et audit du réseau

## Résumé
hopOS Radar cartographie automatiquement le réseau auquel vous vous connectez :
appareils, passerelle, ports ouverts, services, systèmes d'exploitation et **vulnérabilités**,
le tout dans une interface graphique, avec un **rapport d'audit** exportable.

Lancement : menu **hopOS Radar**, raccourci **Super+R**, ou `hopos-radar` dans un terminal.

## Fonctionnement
1. Vous vous connectez à un réseau (Wi-Fi ou câble).
2. **Première connexion à ce réseau** : une notification demande l'autorisation d'audit.
   Vous indiquez s'il s'agit de **votre réseau** ou d'un **réseau client** (référence du contrat
   obligatoire) et vous cochez l'attestation. Ce choix est mémorisé pour ce réseau.
3. **Connexions suivantes** : l'audit démarre **automatiquement** (option désactivable).
4. À la fin, une notification résume le résultat : appareils, ports, vulnérabilités, score.

| Onglet | Contenu |
|---|---|
| Carte | Internet → passerelle → appareils ; couleur = gravité la plus élevée ; clic = détail |
| Appareils | Liste filtrable : IP, MAC, fabricant, système, ports, risque |
| Vulnérabilités | Constats classés par gravité, avec explication, **correction** et preuve technique |
| Réseau | SSID, BSSID, canal, sécurité Wi-Fi, passerelle, DNS, note et score, autorisation |
| Historique | Les 200 derniers audits, rechargeables |

## Profils d'audit
| Profil | Contenu | Durée indicative (réseau /24) |
|---|---|---|
| Rapide | 100 ports courants, versions | 1 à 3 min |
| Standard | 1 000 ports, versions, système, contrôles de sécurité | 5 à 15 min |
| Approfondi | 65 535 ports TCP + UDP essentiels, contrôles complets | 30 min et plus |

## Vulnérabilités détectées (extrait)
EternalBlue (MS17-010), SMBv1, signature SMB non exigée, Telnet, FTP anonyme, interface
d'administration en HTTP, RDP sans NLA, VNC sans mot de passe, Redis et MongoDB sans
authentification, bases de données exposées, SNMP « public », UPnP, Heartbleed, POODLE,
CCS Injection, SSLv2, certificats expirés ou auto-signés, algorithmes SSH faibles, méthodes
HTTP risquées, Wi-Fi ouvert, WEP ou WPA1 et, en option, les **CVE connues** des versions
détectées (base Vulners, avec indication des exploits publics).

Les contrôles utilisent uniquement des scripts nmap de catégorie **« safe »** : aucun test
destructif, aucune force brute, aucune exploitation.

## Rapport d'audit
Menu **⋯ → Exporter le rapport** : fichier HTML autonome (imprimable en PDF), enregistré
dans le coffre de la mission active (`~/Missions/<mission>/rapports`) ou dans Documents.
Sommaire : synthèse, réseau, inventaire, constats détaillés et corrections, méthodologie.

## Sécurité de l'outil
| Point | Mesure |
|---|---|
| Privilèges | Le scan tourne dans un service système confiné (systemd : seules les capacités réseau sont conservées) ; l'interface n'a aucun droit root |
| Accès | Socket local réservé au groupe `sudo` (vérification des identifiants du processus) |
| Périmètre | Uniquement le sous-réseau connecté (limité à 4 096 adresses) ; jamais de cible saisie librement |
| Cadre légal | Autorisation obligatoire par réseau, attestation, journal `/var/log/hopos/radar.log` |
| Données hostiles | Bannières et réponses réseau nettoyées, aucun balisage interprété, rapport HTML échappé avec CSP |
| Confidentialité | Recherche de CVE en ligne désactivée par défaut ; seuls noms et versions de logiciels sont envoyés si activée |

## Administration
```bash
systemctl status hopos-radar        # état du service
sudo journalctl -u hopos-radar      # journal technique
sudo cat /var/log/hopos/radar.log   # autorisations et audits
```
Autorisations et audits : `/var/lib/hopos-radar/` (root, 0600).

## Limites
- Sans droits root (mode limité), ni ARP, ni détection du système, ni UDP.
- La gravité est indicative : elle doit être confirmée par l'auditeur avant rapport final.
- Un réseau qui isole ses clients (Wi-Fi public) ne montre que la passerelle.

## Avertissement
Un audit n'est légal que sur un réseau que vous possédez ou pour lequel vous disposez d'une
autorisation écrite. L'attestation enregistrée par Radar ne remplace pas ce document.

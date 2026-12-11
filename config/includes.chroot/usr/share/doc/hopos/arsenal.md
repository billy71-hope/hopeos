# hopOS Arsenal — console d'attaque pour pentest autorisé

## Résumé

Arsenal réunit dans une seule interface graphique les outils offensifs de hopOS, pour qu'un **pentester** teste une cible (énumération, force brute, audit web, cassage de mots de passe) et **corrige les failles avant un attaquant**. Chaque action est bornée au **périmètre de la mission autorisée**.

> **Usage strictement encadré.** N'utilisez Arsenal que sur des systèmes qui vous appartiennent ou pour lesquels vous disposez d'une **autorisation écrite**. Au Bénin, l'accès et le maintien frauduleux dans un système, ainsi que l'entrave à son fonctionnement, sont réprimés par le **Code du numérique (loi n° 2017-20)**.

Lancement : `hopos-arsenal` · raccourci **Maj+Super+A** · menu Sécurité.

## Garde-fous (non contournables depuis l'interface)

1. **Périmètre de mission.** Toute action réseau passe par `hopos scope` : si une mission est active, la cible doit être **dans son périmètre** et dans sa **fenêtre horaire**, sinon l'action est refusée.
2. **Attestation.** Sans mission active, une attestation d'autorisation est demandée pour **chaque cible** avant la première action.
3. **Aucun shell.** Les commandes sont construites en listes d'arguments ; la cible et les champs sont validés. Aucune donnée réseau n'est interprétée comme du balisage.
4. **Pas de masse, pas de déni de service.** Une cible à la fois, débits bornés par défaut (par exemple nuclei limité, hydra avec un nombre de connexions plafonné).
5. **Traçabilité.** Chaque commande est journalisée (horodatage, cible, outil) dans `~/.local/share/hopos/arsenal/` et notée dans le coffre de la mission.

Arsenal **n'implémente aucune technique d'attaque** : il pilote les outils installés et affiche leur sortie en direct, avec les résultats notables mis en avant.

## Outils

### Énumération
| Outil | Rôle | Commande |
|---|---|---|
| Scan services et versions | Ports ouverts, services, versions | `nmap -sV -sC` |
| Recherche de vulnérabilités | Failles connues sur les services | `nmap --script vuln` |
| Énumération SMB / Windows | Partages, session nulle, politique de mots de passe | `netexec smb` |
| Chaînes SNMP | Communautés SNMP par défaut | `onesixtyone` |

### Force brute (authentification)
| Outil | Cible | Commande |
|---|---|---|
| SSH, FTP, RDP | Services réseau | `hydra` |
| Formulaire web | Page de connexion | `hydra http-post-form` |

Utilisateur unique ou liste, dictionnaire de mots de passe au choix (rockyou, SecLists…), nombre de connexions parallèles plafonné.

### Web
| Outil | Rôle | Commande |
|---|---|---|
| Audit serveur web | Fichiers dangereux, mauvaises configs | `nikto` |
| Scan de failles | CVE et expositions | `nuclei` |
| Découverte de répertoires | Pages et dossiers cachés | `gobuster dir` |
| Audit WordPress | Version, extensions, comptes | `wpscan` |
| Détection d'injection SQL | Paramètres vulnérables (niveau/risque bas) | `sqlmap` |

### Mots de passe (hors ligne, sans réseau)
| Outil | Rôle | Commande |
|---|---|---|
| John the Ripper | Casse un fichier de hachés, format détecté | `john` |
| hashcat | Cassage accéléré (mode à préciser) | `hashcat` |

Ces deux outils travaillent sur un **fichier de hachés déjà récupéré** pendant la mission ; aucune connexion réseau, donc aucun contrôle de périmètre.

## Déroulement type d'une mission

```
1. hopos mission new client-x --client "Mairie" --scope 10.10.0.0/24 --start … --end …
2. Radar cartographie le réseau, repère les services.
3. Arsenal → Énumération (nmap -sV, --script vuln) sur une cible du périmètre.
4. Arsenal → Force brute / Web selon les services trouvés.
5. Les preuves et notes sont consignées dans le coffre chiffré de la mission.
6. Rapport remis au client avec les corrections.
```

## Sécurité du code

- Exécution sans droits root ; processus isolé dans son groupe (arrêt propre de toute l'arborescence).
- Sortie bornée en mémoire ; fichiers de journal privés (0600).
- Le contrôle de périmètre est délégué à `hopos scope`, déjà testé et commun à tout hopOS.

## Essayer sans construire l'ISO

```sh
./essayer-outils.sh arsenal
```

(SecLists et rockyou sont installés par hopos-outils ; sans eux, les dictionnaires de dirb suffisent pour tester.)

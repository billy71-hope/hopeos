# Monter son propre serveur VPN WireGuard

> **En bref** : en 15 minutes, vous installez un VPN **qui n'appartient qu'à vous** sur un petit serveur loué (environ 4 à 6 € par mois) ou sur une machine chez vous. Un script fait tout le travail ; vous importez ensuite le fichier obtenu dans **hopOS Anonymat → VPN**.

**Sommaire**

1. [Pourquoi son propre serveur ?](#1-pourquoi-son-propre-serveur)
2. [Ce qu'il vous faut](#2-ce-quil-vous-faut)
3. [Option A : serveur loué (VPS)](#3-option-a-serveur-loue-vps)
4. [Option B : serveur à la maison](#4-option-b-serveur-a-la-maison)
5. [Installer le serveur](#5-installer-le-serveur)
6. [Connecter hopOS](#6-connecter-hopos)
7. [Ajouter un téléphone ou un autre PC](#7-ajouter-un-telephone-ou-un-autre-pc)
8. [Sécuriser et entretenir le serveur](#8-securiser-et-entretenir-le-serveur)
9. [Retirer un appareil](#9-retirer-un-appareil)
10. [Dépannage](#10-depannage)
11. [Installation manuelle (pour comprendre)](#11-installation-manuelle-pour-comprendre)

---

## 1. Pourquoi son propre serveur ?

| | VPN commercial (Mullvad, Proton…) | Votre serveur WireGuard |
|---|---|---|
| Qui voit votre trafic ? | Le fournisseur (sur promesse de « no log ») | **Vous seul** (et l'hébergeur du serveur, qui voit du trafic chiffré sortant) |
| Adresse IP de sortie | Partagée avec des milliers d'utilisateurs | **Fixe et à vous** (utile pour l'autoriser chez un client) |
| Anonymat face aux sites | Bon (IP partagée) | Faible : l'IP est liée à votre compte chez l'hébergeur |
| Coût | 5 à 10 € par mois | 4 à 6 € par mois (VPS) ou gratuit (maison) |
| Usage idéal | Anonymat, changer de pays | **Wi-Fi public sûr**, IP fixe pour les missions, accès à votre réseau |

> **À retenir** : votre propre serveur protège vos connexions sur les réseaux non fiables (hôtel, gare, client) et vous donne une IP fixe. Pour être **anonyme** face aux sites, préférez Tor ou un VPN commercial.

---

## 2. Ce qu'il vous faut

- Un serveur sous **Debian 12 ou plus récent**, ou **Ubuntu 22.04 ou plus récent**, avec un accès root en SSH ;
- son **port UDP 51820** joignable depuis Internet ;
- environ **15 minutes**.

Le script d'installation est fourni avec hopOS :
`/usr/share/hopos/vpn/installer-serveur-wireguard.sh`

---

## 3. Option A : serveur loué (VPS)

C'est l'option la plus simple et la plus fiable.

1. Louez le plus petit **VPS** chez un hébergeur (OVHcloud, Hetzner, Scaleway, Infomaniak…) : 1 processeur et 1 Go de mémoire suffisent largement. Choisissez **Debian 12** et un pays proche de vous (meilleur débit).
2. À la création, ajoutez votre **clé SSH** plutôt qu'un mot de passe (création ci-dessous si vous n'en avez pas).
3. Notez l'**adresse IP publique** du serveur (ex. `203.0.113.10`).
4. Si l'hébergeur propose un **pare-feu réseau** (« security group »), ouvrez **UDP 51820** en entrée, en plus de **TCP 22** (SSH).

Créer une clé SSH sur hopOS (une seule fois) :

```sh
ssh-keygen -t ed25519
cat ~/.ssh/id_ed25519.pub     # à coller dans l'interface de l'hébergeur
```

---

## 4. Option B : serveur à la maison

Un vieux PC, un mini-PC ou un Raspberry Pi sous Debian fait l'affaire, s'il reste **allumé en permanence**.

1. Donnez-lui une **adresse fixe** sur votre réseau local (réglage « bail DHCP statique » de la box).
2. Dans la box, **redirigez le port UDP 51820** vers cette adresse (menu NAT/PAT ou « redirection de ports »).
3. Votre IP publique change-t-elle ? Créez un nom **DynDNS** gratuit (DuckDNS, No-IP, ou celui de votre box), par exemple `monvpn.duckdns.org`.
4. Lors de l'installation, indiquez cette adresse avec `WG_ENDPOINT` (voir ci-dessous).

> Certaines offres Internet (4G/5G, fibre en CGNAT) ne permettent pas de recevoir des connexions : choisissez alors l'option A.

---

## 5. Installer le serveur

Depuis hopOS, **copiez le script** sur le serveur, puis lancez-le :

```sh
scp /usr/share/hopos/vpn/installer-serveur-wireguard.sh root@203.0.113.10:
ssh root@203.0.113.10
sh installer-serveur-wireguard.sh
```

Serveur **à la maison** (derrière une box) : précisez l'adresse publique ou le nom DynDNS.

```sh
WG_ENDPOINT=monvpn.duckdns.org sh installer-serveur-wireguard.sh
```

Le script :

| Étape | Détail |
|---|---|
| Installe | WireGuard, nftables, Unbound (DNS privé), qrencode |
| Crée le serveur | Interface `wg0`, réseau `10.66.66.0/24` (et IPv6 si le serveur en a), clés générées sur place |
| Configure le routage | Partage de connexion (NAT) uniquement pour le tunnel, persistant au redémarrage |
| Installe un DNS privé | Unbound, joignable **seulement** depuis le tunnel : vos requêtes DNS ne passent par aucun tiers |
| Adapte UFW | S'il est actif : ouverture du port et du routage du tunnel |
| Crée votre premier appareil | `/root/hopos-vpn/hopos.conf`, avec clé pré-partagée (protection supplémentaire) |
| Vérifie | Affiche ✔ ou ✘ pour WireGuard, le DNS et le routage |

Port différent (si 51820 est bloqué) : `WG_PORT=443 sh installer-serveur-wireguard.sh`.

---

## 6. Connecter hopOS

Récupérez d'abord le fichier de l'appareil (commande à taper sur hopOS) :

```sh
scp root@203.0.113.10:/root/hopos-vpn/hopos.conf ~/
```

Puis :

1. Ouvrez **hopOS Anonymat** → onglet **VPN** → nommez-le (ex. `maison`) → **Choisir un fichier** → sélectionnez `hopos.conf`. Votre mot de passe est demandé une fois.
2. Cliquez sur **Connecter**.
3. Activez **Coupe-circuit automatique** : si le VPN tombe, rien ne sort en clair.
4. Cliquez sur **Tester** (anti-fuite) : tout doit être vert.
5. **Supprimez la copie** du fichier, qui contient votre clé privée : `rm ~/hopos.conf`.

En ligne de commande, l'équivalent :

```sh
sudo hopos vpn import --file ~/hopos.conf --name maison
hopos vpn up maison
sudo hopos vpn auto on
hopos leaktest
```

---

## 7. Ajouter un téléphone ou un autre PC

**Un fichier par appareil** : ne partagez jamais le même entre deux appareils.

```sh
ssh root@203.0.113.10
sh installer-serveur-wireguard.sh telephone
qrencode -t ansiutf8 < /root/hopos-vpn/telephone.conf
```

Sur le téléphone : application **WireGuard** (officielle) → **+** → **Scanner un QR code**.

---

## 8. Sécuriser et entretenir le serveur

Un serveur exposé sur Internet doit être entretenu. À faire **une fois** :

```sh
# Mises à jour de sécurité automatiques
apt install -y unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades

# SSH : connexion par clé uniquement (vérifiez d'abord que votre clé fonctionne !)
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
systemctl reload ssh

# Bannissement des attaques par force brute sur SSH
apt install -y fail2ban
```

Ensuite, **chaque mois** : `apt update && apt full-upgrade`, puis redémarrez si un nouveau noyau a été installé.

Commandes utiles **sur le serveur** :

| Commande | Effet |
|---|---|
| `wg show` | Appareils connectés, dernière poignée de main, volume échangé |
| `systemctl status wg-quick@wg0` | État du service VPN |
| `journalctl -u wg-quick@wg0` | Journal du service |
| `ls /root/hopos-vpn/` | Fichiers des appareils créés |

---

## 9. Retirer un appareil

Appareil perdu ou volé : retirez-le **immédiatement**.

1. Sur le serveur, ouvrez `/etc/wireguard/wg0.conf` et supprimez le bloc `# Appareil : <nom>` suivi de son `[Peer]` (4 lignes).
2. Supprimez son fichier : `rm /root/hopos-vpn/<nom>.conf`.
3. Appliquez sans couper les autres appareils :

```sh
wg-quick strip wg0 > /tmp/wg0 && wg syncconf wg0 /tmp/wg0 && rm /tmp/wg0
```

---

## 10. Dépannage

| Symptôme | Cause probable et solution |
|---|---|
| « Connexion impossible » ou aucune poignée de main (`wg show` sur le serveur) | Port UDP fermé : pare-feu de l'hébergeur, redirection de la box, ou réseau qui bloque l'UDP. Essayez `WG_PORT=443` |
| Connecté, mais aucun site ne s'ouvre | Sur le serveur, `sysctl net.ipv4.ip_forward` doit valoir 1 ; vérifiez `nft list table inet hopos_wg` |
| Les sites s'ouvrent par leur IP mais pas par leur nom | DNS : `systemctl status unbound` sur le serveur |
| Plus aucun réseau après une déconnexion du VPN | C'est le **coupe-circuit** qui fonctionne : reconnectez le VPN, ou désactivez-le (Bouclier → Coupe-circuit → Désactiver) |
| Le script s'arrête sur « derrière une box ou un NAT » | Relancez avec `WG_ENDPOINT=<IP publique ou nom DynDNS>` (voir section 4) |
| Débit faible | Choisissez un serveur plus proche ; WireGuard lui-même est très rapide |

---

## 11. Installation manuelle (pour comprendre)

Le script ne fait rien de magique. Voici l'essentiel, à adapter :

```ini
# /etc/wireguard/wg0.conf (serveur)
[Interface]
Address = 10.66.66.1/24
ListenPort = 51820
PrivateKey = <clé privée du serveur : wg genkey>
PostUp = nft -f /etc/wireguard/hopos-nat.nft
PostDown = nft delete table inet hopos_wg

[Peer]
PublicKey = <clé publique de l'appareil>
PresharedKey = <wg genpsk>
AllowedIPs = 10.66.66.2/32
```

```ini
# Fichier de l'appareil (client)
[Interface]
PrivateKey = <clé privée de l'appareil>
Address = 10.66.66.2/32
DNS = 10.66.66.1

[Peer]
PublicKey = <clé publique du serveur>
PresharedKey = <la même que ci-dessus>
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

`AllowedIPs = 0.0.0.0/0, ::/0` côté appareil fait passer **tout** le trafic, IPv6 compris, dans le tunnel : aucune fuite hors VPN.

---

**Rappel légal** : un VPN protège vos communications ; il ne rend pas légales des actions qui ne le sont pas. N'utilisez votre serveur que pour vos propres usages et vos missions autorisées. Retour au [guide d'utilisation](guide-utilisateur.html).

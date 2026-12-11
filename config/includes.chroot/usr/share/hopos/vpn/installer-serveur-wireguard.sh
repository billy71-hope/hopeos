#!/bin/sh
# =============================================================================
#  hopOS — installation d'un serveur VPN WireGuard personnel (Debian 12+ / Ubuntu 22.04+)
#
#  À lancer SUR LE SERVEUR, en root :
#      sudo sh installer-serveur-wireguard.sh            # 1er appareil, nommé « hopos »
#      sudo sh installer-serveur-wireguard.sh telephone  # ajoute un autre appareil
#
#  Variables facultatives :
#      WG_ENDPOINT=vpn.mondomaine.fr   adresse publique du serveur (obligatoire derrière une box/NAT)
#      WG_PORT=51820                   port UDP d'écoute
#
#  Résultat : /root/hopos-vpn/<appareil>.conf, à importer dans hopOS Anonymat → VPN.
#  Idempotent : relancer le script ne casse rien ; avec un nouveau nom, il ajoute un appareil.
#  Guide complet : /usr/share/doc/hopos/vpn-wireguard-serveur.html (sur hopOS).
# =============================================================================
set -eu

WG_IF=wg0
NET4=10.66.66
NET6=fd66:66:66
PORT="${WG_PORT:-51820}"
CLIENT="${1:-hopos}"
OUT=/root/hopos-vpn
CONF=/etc/wireguard/$WG_IF.conf

die() { echo "ERREUR : $*" >&2; exit 1; }
info() { printf '\n==> %s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || die "lancez ce script en root (sudo sh $0)."
[ -r /etc/os-release ] && . /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) die "système non pris en charge (${ID:-inconnu}) : Debian ou Ubuntu requis." ;; esac
case "$CLIENT" in *[!a-z0-9-]*|"") die "nom d'appareil invalide : lettres minuscules, chiffres et « - »." ;; esac
[ "${#CLIENT}" -le 24 ] || die "nom d'appareil trop long (24 caractères max)."
case "$PORT" in *[!0-9]*|"") die "WG_PORT invalide." ;; esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "WG_PORT hors limites."

# --------------------------------------------------------------- réseau public
WAN_IF=$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
[ -n "$WAN_IF" ] || die "aucune route par défaut : le serveur est-il connecté à Internet ?"
if [ -n "${WG_ENDPOINT:-}" ]; then
	case "$WG_ENDPOINT" in *[!A-Za-z0-9.:-]*) die "WG_ENDPOINT invalide." ;; esac
	ENDPOINT="$WG_ENDPOINT"
else
	ENDPOINT=$(ip -4 -o addr show dev "$WAN_IF" scope global | awk '{split($4, a, "/"); print a[1]; exit}')
	case "$ENDPOINT" in
		10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|"")
			die "le serveur est derrière une box ou un NAT ($ENDPOINT).
  Redirigez le port UDP $PORT de la box vers ce serveur, puis relancez avec :
  WG_ENDPOINT=<votre IP publique ou nom DynDNS> sudo -E sh $0 $CLIENT" ;;
	esac
fi
HAS_V6=0
ip -6 route show default 2>/dev/null | grep -q . && HAS_V6=1

# --------------------------------------------------------------- paquets
info "Installation de WireGuard, nftables et du DNS privé (Unbound)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard wireguard-tools nftables unbound qrencode >/dev/null

umask 077
install -d -m 700 /etc/wireguard "$OUT"

# --------------------------------------------------------------- serveur (une seule fois)
if [ ! -f "$CONF" ]; then
	info "Création du serveur $WG_IF (port UDP $PORT)"
	wg genkey > /etc/wireguard/server.key
	wg pubkey < /etc/wireguard/server.key > /etc/wireguard/server.pub
	ADDR="$NET4.1/24"
	[ "$HAS_V6" = 1 ] && ADDR="$ADDR, $NET6::1/64"
	cat > /etc/wireguard/hopos-nat.nft <<EOF
table inet hopos_wg
delete table inet hopos_wg
table inet hopos_wg {
	chain input {
		type filter hook input priority filter - 1; policy accept;
		udp dport $PORT accept
		iifname "$WG_IF" udp dport 53 accept
		iifname "$WG_IF" tcp dport 53 accept
	}
	chain forward {
		type filter hook forward priority filter - 1; policy accept;
		iifname "$WG_IF" oifname "$WAN_IF" accept
		iifname "$WAN_IF" oifname "$WG_IF" ct state established,related accept
		iifname "$WG_IF" oifname "$WG_IF" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "$WAN_IF" ip saddr $NET4.0/24 masquerade
		oifname "$WAN_IF" ip6 saddr $NET6::/64 masquerade
	}
}
EOF
	cat > "$CONF" <<EOF
# Serveur WireGuard hopOS — généré par installer-serveur-wireguard.sh
[Interface]
Address = $ADDR
ListenPort = $PORT
PrivateKey = $(cat /etc/wireguard/server.key)
PostUp = nft -f /etc/wireguard/hopos-nat.nft
PostDown = nft delete table inet hopos_wg
EOF
	chmod 600 "$CONF" /etc/wireguard/server.key /etc/wireguard/hopos-nat.nft

	# Routage IP (persistant)
	cat > /etc/sysctl.d/99-hopos-wireguard.conf <<EOF
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = $HAS_V6
EOF
	sysctl -q --system

	# DNS privé : Unbound n'écoute que sur le tunnel (aucun DNS tiers, pas de résolveur ouvert)
	cat > /etc/unbound/unbound.conf.d/hopos-wireguard.conf <<EOF
server:
    interface: 127.0.0.1
    interface: $NET4.1
    ip-freebind: yes
    access-control: 0.0.0.0/0 refuse
    access-control: 127.0.0.0/8 allow
    access-control: $NET4.0/24 allow
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
EOF
	systemctl enable --now "wg-quick@$WG_IF" >/dev/null
	systemctl restart unbound
fi

# Pare-feu UFW éventuel : il faut lui ouvrir le port et le routage
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
	info "UFW actif : ouverture du port $PORT/udp et du routage du tunnel"
	ufw allow "$PORT/udp" >/dev/null
	ufw allow in on "$WG_IF" to any port 53 >/dev/null
	ufw route allow in on "$WG_IF" out on "$WAN_IF" >/dev/null
fi

# --------------------------------------------------------------- appareil (client)
if [ -f "$OUT/$CLIENT.conf" ]; then
	info "L'appareil « $CLIENT » existe déjà : $OUT/$CLIENT.conf"
else
	info "Ajout de l'appareil « $CLIENT »"
	N=2
	while grep -q "AllowedIPs = $NET4.$N/32" "$CONF"; do
		N=$((N + 1))
		[ "$N" -le 254 ] || die "plus d'adresse libre dans $NET4.0/24."
	done
	CKEY=$(wg genkey)
	CPUB=$(printf '%s' "$CKEY" | wg pubkey)
	PSK=$(wg genpsk)
	PEER_IPS="$NET4.$N/32"
	CLIENT_ADDR="$NET4.$N/32"
	if [ "$HAS_V6" = 1 ]; then
		PEER_IPS="$PEER_IPS, $NET6::$N/128"
		CLIENT_ADDR="$CLIENT_ADDR, $NET6::$N/128"
	fi
	cat >> "$CONF" <<EOF

# Appareil : $CLIENT
[Peer]
PublicKey = $CPUB
PresharedKey = $PSK
AllowedIPs = $PEER_IPS
EOF
	case "$ENDPOINT" in *:*:*) EP="[$ENDPOINT]:$PORT" ;; *) EP="$ENDPOINT:$PORT" ;; esac
	cat > "$OUT/$CLIENT.conf" <<EOF
# VPN WireGuard personnel — appareil « $CLIENT »
# À importer dans hopOS : Anonymat → VPN → Choisir un fichier
[Interface]
PrivateKey = $CKEY
Address = $CLIENT_ADDR
DNS = $NET4.1

[Peer]
PublicKey = $(cat /etc/wireguard/server.pub)
PresharedKey = $PSK
Endpoint = $EP
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF
	chmod 600 "$OUT/$CLIENT.conf"
	# Prise en compte à chaud, sans couper les autres appareils
	TMP=$(mktemp)
	wg-quick strip "$WG_IF" > "$TMP"
	wg syncconf "$WG_IF" "$TMP"
	rm -f "$TMP"
fi

# --------------------------------------------------------------- vérification
info "Vérification"
systemctl is-active --quiet "wg-quick@$WG_IF" && echo "  ✔ WireGuard actif ($WG_IF, port UDP $PORT)" || echo "  ✘ WireGuard inactif : journalctl -u wg-quick@$WG_IF"
systemctl is-active --quiet unbound && echo "  ✔ DNS privé actif ($NET4.1)" || echo "  ✘ Unbound inactif : journalctl -u unbound"
[ "$(sysctl -n net.ipv4.ip_forward)" = 1 ] && echo "  ✔ Routage IPv4 activé" || echo "  ✘ Routage IPv4 désactivé"
echo "  Appareils déclarés : $(grep -c '^\[Peer\]' "$CONF")"

cat <<EOF

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 Serveur prêt. Fichier de l'appareil « $CLIENT » : $OUT/$CLIENT.conf

 Sur hopOS, récupérez-le (il contient une clé privée : ne l'envoyez
 jamais par e-mail ou messagerie) :
     scp root@$ENDPOINT:$OUT/$CLIENT.conf ~/
 puis : hopOS Anonymat → VPN → Choisir un fichier → Connecter.
 Supprimez ensuite la copie locale : rm ~/$CLIENT.conf

 Téléphone (application WireGuard) : scannez ce QR code :
     qrencode -t ansiutf8 < $OUT/$CLIENT.conf
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EOF

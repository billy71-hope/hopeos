#!/bin/sh
# hopOS 1.0.0 — construction de l'ISO
# Usage : sudo ./build.sh [--neuf] [--rapide] [--leger] [--actualiser]
set -eu

cd "$(dirname "$0")"

# Options : --actualiser (système déjà construit, configuration changée), --rapide (compression
# zstd, une seule somme de contrôle interne), --neuf (tout reconstruire), --leger (édition légère :
# système, bureau et applications hopOS, sans les outils de pentest ni de développement, installables
# ensuite avec hopos-outils-debian, hopos-outils et hopos-developpement). Combinables.
OPT_ACTUALISER=0; OPT_NEUF=0; HOPOS_RAPIDE=0; LEGER=0
for a in "$@"; do
	case "$a" in
		--actualiser) OPT_ACTUALISER=1 ;;
		--rapide) HOPOS_RAPIDE=1 ;;
		--neuf) OPT_NEUF=1 ;;
		--leger) LEGER=1 ;;
		*) echo "Option inconnue : $a (--actualiser, --rapide, --neuf, --leger)" >&2; exit 2 ;;
	esac
done
export HOPOS_RAPIDE
VERSION=1.0.0
# Édition : lue par les listes de paquets (« #if HOPOS_EDITION complete ») et par les hooks (/etc/hopos/edition)
if [ "$LEGER" = 1 ]; then
	LB_HOPOS_EDITION=legere
	ISO_NAME="hopOS-${VERSION}-leger-amd64.iso"
else
	LB_HOPOS_EDITION=complete
	ISO_NAME="hopOS-${VERSION}-amd64.iso"
fi
export LB_HOPOS_EDITION

if [ "$(id -u)" -ne 0 ]; then
	echo "Ce script doit être lancé en root : sudo ./build.sh" >&2
	exit 1
fi

echo "==> Installation des outils de build"
apt-get update
apt-get install -y live-build debootstrap debian-archive-keyring \
	xorriso squashfs-tools librsvg2-bin unzip

# « sudo ./build.sh --actualiser » : système déjà construit, mais configuration changée (paquets,
# fichiers, hooks). On rejoue l'installation des paquets, la copie des fichiers, les hooks et toute
# la création de l'ISO, sans rien retélécharger d'inutile. L'ancienne image compressée (≈ 18 Go)
# est supprimée d'abord : elle sera refaite.
ACTUALISER=0
if [ "$OPT_ACTUALISER" = 1 ] && [ -f .build/bootstrap ] && [ -s chroot/var/lib/dpkg/status ]; then
	ACTUALISER=1
	echo "==> ACTUALISATION du système déjà construit (paquets, fichiers, hooks, ISO)"
	rm -rf binary chroot/packages chroot/root/packages.chroot
	rm -f chroot/filesystem.squashfs
	rm -f .build/chroot_archives .build/chroot_package-lists* .build/chroot_install-packages* \
		.build/chroot_includes_after_packages* .build/chroot_hooks* .build/binary* .build/installer_*
	rm -f hopOS-*.iso
fi

# Construction neuve : l'ancien système est supprimé AVANT de mesurer la place libre
# (les paquets déjà téléchargés, dans cache/, sont conservés et réutilisés).
if [ "$OPT_NEUF" = 1 ] && [ -d chroot ]; then
	echo "==> Construction neuve : suppression de l'ancien système (paquets téléchargés conservés)"
	lb clean || true
	rm -f build.log
fi

# Changement de base (anciennes constructions sur Kali) : le cache de paquets n'est plus valable.
if [ "$OPT_NEUF" = 1 ] && ls cache/packages.chroot cache/packages.binary cache/bootstrap 2>/dev/null | grep -q kali; then
	echo "==> Ancien cache de paquets (base Kali) supprimé : hopOS est construit sur Debian"
	lb clean --cache || rm -rf cache
fi

AVAIL_GB=$(df -P --block-size=1G . | awk 'NR==2 {print $4}')
# Construction neuve : 80 Go. Reprise (système déjà construit) : 40 Go pour la compression + l'ISO.
# Reprise d'un build interrompu pendant l'installation des paquets (chroot déjà rempli, cache
# téléchargé) : 55 Go (fin de l'installation + compression + ISO).
# Système déjà amorcé (debootstrap fait, base dpkg présente) : on reprend toujours, jamais « lb clean »
# (il effacerait des dizaines de Go déjà installés). Ne dépend pas des marqueurs .build/chroot_* :
# une tentative interrompue peut les avoir retirés.
SYSTEME_PRESENT=0
if [ "$OPT_NEUF" != 1 ] && [ -f .build/bootstrap ] && [ -s chroot/var/lib/dpkg/status ]; then
	SYSTEME_PRESENT=1
fi
NEED_GB=80
if [ "$SYSTEME_PRESENT" = 1 ]; then
	if [ -f .build/chroot_hooks ]; then NEED_GB=40; else NEED_GB=55; fi
	# Actualisation : quelques Go de paquets (GNOME, Chrome) + compression + ISO
	[ "$ACTUALISER" = 1 ] && NEED_GB=45
fi
if [ "$AVAIL_GB" -lt "$NEED_GB" ]; then
	echo "Espace disque insuffisant : ${AVAIL_GB} Go libres, ${NEED_GB} Go requis." >&2
	exit 1
fi

# Les montages du chroot (/proc, /sys, /dev/pts) ne survivent pas à un arrêt, un redémarrage
# ou un échec, mais leurs marqueurs (.build/chroot_*) restent : live-build croirait alors qu'ils
# sont montés et les paquets (Java, lighttpd, auditd…) échoueraient à se configurer.
reparer_montages() {
	# Verrou de live-build laissé par une coupure (« lb … already locked ») : sans danger à retirer,
	# ce script est le seul à lancer live-build dans ce dossier.
	rm -f .lock
	for pair in proc:proc sysfs:sys devpts:dev/pts selinuxfs:sys/fs/selinux; do
		mountpoint -q "chroot/${pair#*:}" || rm -f ".build/chroot_${pair%%:*}"
	done
}

# Paquets laissés à moitié configurés par une coupure : on les termine, /proc monté.
terminer_configuration() {
	[ -x chroot/usr/bin/dpkg ] || return 0
	[ -n "$(chroot chroot dpkg --audit 2>/dev/null)" ] || return 0
	echo "==> Fin de configuration des paquets interrompus (dpkg --configure -a)"
	mountpoint -q chroot/proc || mount -t proc proc chroot/proc
	mountpoint -q chroot/sys || mount -t sysfs sysfs chroot/sys
	mkdir -p chroot/dev/pts
	mountpoint -q chroot/dev/pts || mount -t devpts devpts chroot/dev/pts
	chroot chroot env DEBIAN_FRONTEND=noninteractive dpkg --configure -a || true
	umount chroot/dev/pts chroot/sys chroot/proc 2>/dev/null || true
	reparer_montages
}

# Reprise : si le système (chroot) est déjà construit, on repart de l'étape interrompue
# au lieu de tout refaire. « sudo ./build.sh --neuf » force une construction complète.
REPRISE=0
if [ "$SYSTEME_PRESENT" = 1 ]; then
	REPRISE=1
	# Fichiers et pré-téléchargements toujours recopiés à la reprise (ils ont pu changer depuis)
	rm -f .build/chroot_includes_after_packages
	# Dépôt local des paquets hopOS reconstruit à partir de config/packages.chroot (sinon live-build
	# réutilise l'ancien : paquets manquants ou versions différentes de celles du dépôt en ligne).
	rm -rf chroot/packages chroot/root/packages.chroot
	rm -f .build/chroot_archives
	# Copie du système pour la compression (chroot/chroot) disparue après un échec : on la refait
	[ -d chroot/chroot ] || rm -f .build/binary_chroot .build/binary_rootfs
	if [ ! -f .build/chroot_hooks ]; then
		# Arrêt pendant l'installation des paquets : on garde le système déjà installé, mais on
		# relit les listes de paquets (elles ont pu changer) et on relance l'installation.
		echo "==> REPRISE : installation des paquets interrompue, on la termine (système conservé)"
		rm -f .build/chroot_package-lists* .build/chroot_install-packages*
	else
		echo "==> REPRISE : système déjà construit, reprise à l'étape interrompue"
	fi
	reparer_montages
	terminer_configuration
else
	echo "==> Nettoyage d'un éventuel build précédent (les paquets déjà téléchargés sont conservés)"
	lb clean || true
	rm -f build.log
fi

echo "==> Configuration"
# Documentation française embarquée dans l'ISO (/usr/share/doc/hopos)
DOC=config/includes.chroot/usr/share/doc/hopos
mkdir -p "$DOC"
python3 -I packaging/guide-html.py || echo "  (guide HTML non régénéré : python3-markdown absent, version existante conservée)"
cp README.md "$DOC/"
cp docs/*.md docs/*.html "$DOC/"

# Bannière hopOS de l'installateur (remplace celle de la distribution de base)
mkdir -p config/includes.installer/usr/share/graphics
for n in logo_debian logo_debian_dark; do
	rsvg-convert -w 800 -h 75 -o "config/includes.installer/usr/share/graphics/$n.png" \
		config/includes.chroot/usr/share/hopos/brand/installer-banner.svg
done

# Téléchargements robustes sur connexion lente ou instable (construction et système installé)
mkdir -p config/apt
cat > config/apt/apt.conf <<'APT'
Acquire::Retries "10";
Acquire::http::Timeout "60";
Acquire::https::Timeout "60";
Acquire::http::Pipeline-Depth "0";
APT

# Toujours régénérée (aussi en reprise) : options de démarrage, nom du volume… Sans effet sur le système déjà construit.
lb config

# Composants hopOS installés en paquets .deb (dpkg les connaît : mises à jour via le dépôt signé)
echo "==> Paquets hopOS (.deb)"
python3 -I packaging/build-debs.py
mkdir -p config/packages.chroot
rm -f config/packages.chroot/hopos-*.deb
cp dist/debs/hopos-*.deb config/packages.chroot/
# Paquets d'ajout de l'édition légère (outils, développement) : jamais dans l'ISO. live-build installe
# tout paquet local ; eux tireraient l'édition complète. Ils restent dans le dépôt de mises à jour.
rm -f config/packages.chroot/hopos-outils-debian_*.deb config/packages.chroot/hopos-developpement_*.deb
rm -f chroot/packages/hopos-outils-debian_*.deb chroot/packages/hopos-developpement_*.deb 2>/dev/null || true

mkdir -p config/includes.chroot/etc/hopos
echo "$LB_HOPOS_EDITION" > config/includes.chroot/etc/hopos/edition

# Aucune marque d'une autre distribution, dès la construction
mkdir -p config/archives
cp config/includes.chroot/etc/apt/preferences.d/hopos-sans-marque config/archives/hopos-construction.pref.chroot

# Pré-téléchargements hors Kali (./precharger-extras.sh) : intégrés au build, retirés de l'ISO
EXTRAS_SRC="/home/${SUDO_USER:-root}/hopos-cache/extras"
EXTRAS_DST=config/includes.chroot/var/cache/hopos-extras
rm -rf "$EXTRAS_DST"
if [ -d "$EXTRAS_SRC" ]; then
	echo "==> Pré-téléchargements : $(du -sh "$EXTRAS_SRC" | cut -f1) intégrés (pas de retéléchargement)"
	mkdir -p "$EXTRAS_DST/bin"
	cp -al "$EXTRAS_SRC/." "$EXTRAS_DST/" 2>/dev/null || cp -a "$EXTRAS_SRC/." "$EXTRAS_DST/"
	install -m 0755 packaging/extras-curl "$EXTRAS_DST/bin/curl"
else
	echo "==> Aucun pré-téléchargement (./precharger-extras.sh) : ces fichiers viendront d'Internet"
fi

echo "==> Construction (édition légère : ~2 Go à télécharger, ISO d'environ 4 Go ; complète : ~10 Go, ISO d'environ 20 Go)"
# Connexion instable : jusqu'à 8 tentatives. Le cache (dossier cache/) garde tout ce qui a
# déjà été téléchargé : chaque reprise ne retélécharge que ce qui manque.
TRY=1
MAX_TRY=8
until lb build; do
	if [ "$TRY" -ge "$MAX_TRY" ]; then
		echo "ÉCHEC après $MAX_TRY tentatives. Relancez « sudo ./build.sh » : le cache est conservé." >&2
		exit 1
	fi
	TRY=$((TRY + 1))
	echo "==> Échec (souvent une coupure réseau). Nouvelle tentative $TRY/$MAX_TRY dans 60 s..."
	# Reste d'une tentative interrompue (bloquerait la suivante : « mv: impossible d'écraser binary.deb »)
	rm -rf binary.deb binary.udeb
	sleep 60
	until getent hosts deb.debian.org >/dev/null 2>&1; do
		echo "    Réseau indisponible, attente..."
		sleep 30
	done
	# live-build reprend seul à la première étape non terminée (.build/) : rien n'est refait
	reparer_montages
	terminer_configuration
done

ISO=$(ls -1 hopOS-${VERSION}*.iso 2>/dev/null | head -n1 || true)
if [ -z "$ISO" ]; then
	echo "ÉCHEC : aucune ISO produite. Consultez build.log." >&2
	exit 1
fi

mkdir -p dist
mv "$ISO" "dist/$ISO_NAME"
(cd dist && sha256sum "$ISO_NAME" > "$ISO_NAME.sha256")

if [ -n "${SUDO_USER:-}" ]; then
	chown -R "$SUDO_USER":"$SUDO_USER" dist build.log 2>/dev/null || true
fi

echo
echo "==> ISO prête : $(pwd)/dist/$ISO_NAME"
cat "dist/$ISO_NAME.sha256"

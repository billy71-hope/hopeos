#!/bin/sh
# Publie les paquets hopOS dans le dépôt de mises à jour signé (GitHub Pages).
#
#   ./packaging/publier-mises-a-jour.sh "Message décrivant la mise à jour"
#
# Étapes : construction des .deb → copie dans pool/ → index APT → signature GPG →
# vérification → commit et push sur github.com/billy71-hope/hopos-updates.
# La clé PRIVÉE reste sur ce poste ($GNUPGHOME) ; seule la clé publique est publiée.
set -eu

PROJET="$(cd "$(dirname "$0")/.." && pwd)"
DEPOT="${HOPOS_UPDATES_DIR:-$HOME/hopos-updates}"
export GNUPGHOME="${HOPOS_GNUPGHOME:-$HOME/.local/share/hopos/signature-gnupg}"
CLE=D9F674545EE78C28298E161B6D85B2BBA5AC95D6
MESSAGE="${1:-Mise à jour des paquets hopOS}"

[ -d "$DEPOT/.git" ] || git clone -q https://github.com/billy71-hope/hopos-updates.git "$DEPOT"
gpg --list-secret-keys "$CLE" >/dev/null 2>&1 || { echo "Clé de signature absente de $GNUPGHOME" >&2; exit 1; }

echo "==> Construction des paquets"
python3 -I "$PROJET/packaging/build-debs.py"

echo "==> Copie dans le dépôt"
mkdir -p "$DEPOT/pool/main"
for deb in "$PROJET"/dist/debs/*.deb; do
	cible="$DEPOT/pool/main/$(basename "$deb")"
	if [ -e "$cible" ] && ! cmp -s "$deb" "$cible"; then
		echo "ERREUR : $(basename "$deb") existe déjà avec un contenu différent." >&2
		echo "Augmentez le numéro de version dans packaging/build-debs.py." >&2
		exit 1
	fi
	cp -n "$deb" "$cible"
done

echo "==> Index APT"
cd "$DEPOT"
for arch in all amd64; do
	d="dists/stable/main/binary-$arch"
	mkdir -p "$d"
	apt-ftparchive packages pool/main > "$d/Packages"
	gzip -9nkf "$d/Packages"
	xz -9kf "$d/Packages"
done
apt-ftparchive \
	-o APT::FTPArchive::Release::Origin=hopOS \
	-o APT::FTPArchive::Release::Label=hopOS \
	-o APT::FTPArchive::Release::Suite=stable \
	-o APT::FTPArchive::Release::Codename=hopai \
	-o APT::FTPArchive::Release::Architectures="amd64 all" \
	-o APT::FTPArchive::Release::Components=main \
	-o "APT::FTPArchive::Release::Description=Mises à jour hopOS" \
	release dists/stable > dists/stable/Release

echo "==> Signature"
rm -f dists/stable/InRelease dists/stable/Release.gpg
gpg --batch --yes --local-user "$CLE" --digest-algo SHA512 --clearsign -o dists/stable/InRelease dists/stable/Release
gpg --batch --yes --local-user "$CLE" --digest-algo SHA512 -abs -o dists/stable/Release.gpg dists/stable/Release
gpg --export "$CLE" > hopos-archive-keyring.gpg
gpg --armor --export "$CLE" > hopos-archive-keyring.asc
touch .nojekyll

echo "==> Vérification de la signature"
gpgv --keyring "$DEPOT/hopos-archive-keyring.gpg" dists/stable/InRelease 2>&1 | grep -q "hopOS Archive Signing Key" \
	|| { echo "Signature invalide : publication annulée" >&2; exit 1; }

echo "==> Publication"
git add -A
if git diff --cached --quiet; then
	echo "Rien de nouveau à publier."
	exit 0
fi
git commit -q -m "$MESSAGE"
git push -q origin main
echo "Publié : https://billy71-hope.github.io/hopos-updates (disponible d'ici 1 à 2 minutes)"

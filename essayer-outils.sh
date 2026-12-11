#!/bin/sh
# Essayer les outils réseau de hopOS sur cette Kali, sans construire l'ISO.
#   ./essayer-outils.sh wifi | web | trafic      (sans droits root)
#   ./essayer-outils.sh sentinelle               (le service doit tourner : sudo ./essayer-radar.sh)
set -eu
LIB="$(cd "$(dirname "$0")" && pwd)/config/includes.chroot/usr/local/lib/hopos"
ICONS="$(cd "$(dirname "$0")" && pwd)/config/includes.chroot/usr/share/icons/hicolor/scalable/apps"
case "${1:-}" in
	sentinelle) MOD=sentinel_app ;;
	wifi) MOD=wifi_app ;;
	web) MOD=web_app ;;
	trafic) MOD=traffic_app ;;
	arsenal) MOD=arsenal_app ;;
	*) echo "Usage : $0 sentinelle|wifi|web|trafic|arsenal" >&2; exit 2 ;;
esac
mkdir -p "$HOME/.local/share/icons/hicolor/scalable/apps"
cp -f "$ICONS"/org.hopos.*.svg "$HOME/.local/share/icons/hicolor/scalable/apps/"
exec /usr/bin/python3 -I -c "import sys; sys.path.insert(0, '$LIB'); from radar.gui.$MOD import main; sys.exit(main())"

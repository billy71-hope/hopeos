#!/bin/sh
# Essayer hopOS Radar sur la Kali actuelle, sans construire l'ISO.
# Usage : sudo ./essayer-radar.sh          (service + interface)
# Arrêt : fermez l'interface puis Ctrl+C ici.
set -eu

if [ "$(id -u)" -ne 0 ] || [ -z "${SUDO_USER:-}" ]; then
	echo "Lancez : sudo ./essayer-radar.sh" >&2
	exit 1
fi

LIB="$(cd "$(dirname "$0")" && pwd)/config/includes.chroot/usr/local/lib/hopos"
CSS_ICON="$(cd "$(dirname "$0")" && pwd)/config/includes.chroot/usr/share/icons/hicolor/scalable/apps/org.hopos.Radar.svg"

for p in nmap arp-scan; do
	command -v "$p" >/dev/null || { echo "Paquet manquant : $p (sudo apt install $p)" >&2; exit 1; }
done

install -D -m 0644 "$CSS_ICON" /usr/local/share/icons/hicolor/scalable/apps/org.hopos.Radar.svg

echo "==> Service hopOS Radar (root) — journal : /var/log/hopos/radar.log"
/usr/bin/python3 -I -c "import sys; sys.path.insert(0, '$LIB'); from radar.daemon import main; sys.exit(main())" &
DAEMON=$!
trap 'kill $DAEMON 2>/dev/null; rm -rf /run/hopos-radar' EXIT INT TERM
sleep 2

echo "==> Interface (utilisateur $SUDO_USER)"
sudo -u "$SUDO_USER" env DISPLAY="${DISPLAY:-:0}" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" \
	XDG_RUNTIME_DIR="/run/user/$(id -u "$SUDO_USER")" \
	DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u "$SUDO_USER")/bus" \
	/usr/bin/python3 -I -c "import sys; sys.path.insert(0, '$LIB'); from radar.gui.app import main; sys.exit(main(sys.argv))"

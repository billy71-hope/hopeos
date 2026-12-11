#!/bin/sh
# hopOS — pré-télécharge tout ce que les scripts du build récupèrent hors des dépôts Debian :
# outils OSINT (pipx), dépendances de hopAI (pip), Claude Code (npm), voix et modèles,
# OpenSnitch, binaires PhoneInfoga / waybackurls, police Orbitron.
#
#   ./precharger-extras.sh        sans sudo, relançable (ce qui est déjà là n'est pas retéléchargé)
#
# Résultat : ~/hopos-cache/extras. build.sh l'intègre à l'image ; les scripts du build
# l'utilisent en priorité (empreintes SHA-256 toujours vérifiées) puis le suppriment de l'ISO.
set -eu

X="$HOME/hopos-cache/extras"
PROJET="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$X/files" "$X/wheels" "$X/npm-cache"
chmod 700 "$HOME/hopos-cache"

dl() { # url [sha256]
	nom=$(basename "${1%%\?*}")
	f="$X/files/$nom"
	if [ -n "${2:-}" ] && [ -f "$f" ] && echo "$2  $f" | sha256sum -c - >/dev/null 2>&1; then
		echo "  ✓ $nom (déjà présent)"; return 0
	fi
	[ -z "${2:-}" ] && [ -s "$f" ] && { echo "  ✓ $nom (déjà présent)"; return 0; }
	curl -fL --retry 10 --retry-delay 5 --retry-all-errors -C - -o "$f.part" "$1"
	if [ -n "${2:-}" ]; then
		echo "$2  $f.part" | sha256sum -c - >/dev/null || { rm -f "$f.part"; echo "  ✗ empreinte invalide : $nom" >&2; return 1; }
	fi
	mv "$f.part" "$f"
	echo "  ✓ $nom"
}

echo "==> Fichiers (modèles, binaires, paquets hors Debian)"
dl https://huggingface.co/rhasspy/piper-voices/resolve/main/fr/fr_FR/siwis/medium/fr_FR-siwis-medium.onnx \
	b1d946fd68d0347155fa59bce0a018924abbef3c1561181db45ca463d83963ef
dl https://huggingface.co/rhasspy/piper-voices/resolve/main/fr/fr_FR/siwis/medium/fr_FR-siwis-medium.onnx.json \
	3b3efdbcdcae930c40d8255527170ec5c87bf05e510b67f53d75fd028df40f43
dl https://alphacephei.com/vosk/models/vosk-model-small-fr-0.22.zip
dl https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx \
	8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4
dl https://github.com/opencv/opencv_zoo/raw/main/models/face_recognition_sface/face_recognition_sface_2021dec.onnx \
	0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79
dl https://github.com/evilsocket/opensnitch/releases/download/v1.8.0/opensnitch_1.8.0-1_amd64.deb \
	9f517926877f07761ca95ec43dc9daefecac582574f9856079e1064be3fa1c8a
dl https://github.com/evilsocket/opensnitch/releases/download/v1.8.0/python3-opensnitch-ui_1.8.0-1_all.deb \
	3597e6ae5eedbf706622cd64bddc9649acca165ac1f63a444585dfda5435003d
dl https://github.com/sundowndev/phoneinfoga/releases/download/v2.11.0/phoneinfoga_Linux_x86_64.tar.gz \
	6173dfc4ec009a6fe688068bac5a250646f5a8f56409098f5edcc7e404b12a52
dl https://github.com/tomnomnom/waybackurls/releases/download/v0.1.0/waybackurls-linux-amd64-0.1.0.tgz \
	884786132d11c8eb838fc88626dad96494207c79e436a72870a7d69f147500a6
dl "https://github.com/google/fonts/raw/main/ofl/orbitron/Orbitron%5Bwght%5D.ttf"
dl https://raw.githubusercontent.com/google/fonts/main/ofl/orbitron/OFL.txt

echo "==> Paquets Python (hopAI et outils OSINT) — même version de Python que l'ISO"
export PIP_DISABLE_PIP_VERSION_CHECK=1
python3 -m pip download --quiet --dest "$X/wheels" pip setuptools wheel
python3 -m pip download --quiet --dest "$X/wheels" "$PROJET/config/includes.chroot/opt/hopai/src"
rm -f "$X"/wheels/hopai_assistant-*  # le code de hopAI vient du dépôt, pas du cache
for spec in holehe==1.61 maigret==0.6.7 ghunt==2.3.4 toutatis==1.31 socialscan==2.0.1 frida-tools==14.13.2; do
	python3 -m pip download --quiet --dest "$X/wheels" "$spec" && echo "  ✓ $spec" \
		|| echo "  ✗ $spec (sera téléchargé pendant le build)" >&2
done

echo "==> Claude Code (npm)"
npm cache add --cache "$X/npm-cache" @anthropic-ai/claude-code >/dev/null
# Binaire natif de la plateforme (dépendance optionnelle selon les versions)
npm view @anthropic-ai/claude-code optionalDependencies --json 2>/dev/null \
	| python3 -I -c 'import json,sys; d=json.load(sys.stdin) or {}; [print(f"{k}@{v}") for k,v in d.items() if "linux-x64" in k and "musl" not in k]' \
	| while read -r dep; do npm cache add --cache "$X/npm-cache" "$dep" >/dev/null && echo "  ✓ $dep"; done
echo "  ✓ @anthropic-ai/claude-code@$(npm view @anthropic-ai/claude-code version 2>/dev/null)"

du -sh "$X" | awk '{print "==> Terminé : " $1 " dans ~/hopos-cache/extras"}'

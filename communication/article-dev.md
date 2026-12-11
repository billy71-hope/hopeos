---
title: "J'ai créé ma propre distribution Linux de cybersécurité à 2e année de licence"
tags: linux, security, opensource, debian
---

Je m'appelle Hope, étudiant en deuxième année de licence d'informatique à l'ESGC-VAK, au Bénin. Voici comment j'ai construit **hopOS**, ma distribution Linux de tests d'intrusion basée sur Debian.

## Pourquoi
Comprendre comment fonctionne un système d'exploitation de bout en bout, et proposer un environnement de pentest plus simple à prendre en main, avec des applications graphiques.

## Ce que j'ai appris
1. **live-build** : construire une ISO Debian reproductible, gérer les hooks, les éditions (légère et complète) et les reprises après coupure réseau (fréquentes chez moi !).
2. **Les dépôts APT signés** : publier mes propres paquets `.deb` avec ma clé GPG, servis par GitHub Pages.
3. **La chaîne de confiance** : chaque outil hors Debian est figé sur une version précise et vérifié par empreinte SHA-256 avant installation.
4. **GNOME** : thème, écran de connexion, dconf, extensions.
5. **GTK4/libadwaita en Python** pour les applications (Missions, Radar, Bouclier…).

## Les difficultés
- Une connexion lente et un portail Wi-Fi qui bloquait le HTTPS en plein build.
- Passer d'une base Kali à une base Debian pour faire de hopOS une vraie distribution indépendante.

## La suite
Version anglaise de l'interface, plus de tests, et des contributeurs !

- Site : https://billy71-hope.github.io/hopos/
- Code : https://github.com/billy71-hope/hopos

Vos retours m'intéressent énormément.

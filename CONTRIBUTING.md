# Contribuer à hopOS · Contributing to hopOS

Merci de votre intérêt pour hopOS ! · Thank you for your interest in hopOS!

## 🇫🇷 Comment contribuer

- **Signaler un bug** : ouvrez une *issue* en décrivant ce que vous faisiez, ce que vous attendiez et ce qui s'est passé (avec capture d'écran ou message d'erreur).
- **Proposer une idée** : ouvrez une *issue* « Suggestion ».
- **Envoyer du code** :
  1. créez une branche à partir de `main` ;
  2. faites des changements ciblés, avec des messages de commit clairs en français ;
  3. ouvrez une *pull request* expliquant le pourquoi du changement.
- **Traduire** : l'interface et la documentation sont en français ; les traductions (anglais en priorité) sont très bienvenues.

Règles du projet :

- hopOS sert aux tests d'intrusion **autorisés**, à l'apprentissage et à la défense. Aucune contribution destinée à un usage malveillant ne sera acceptée.
- Pas de secret (clé, mot de passe, jeton) dans le code.
- Les outils ajoutés hors Debian passent par `packaging/outils-manifeste.py` (version figée et empreinte SHA-256).
- Une nouvelle version de paquet se déclare dans `packaging/build-debs.py` (VERSIONS) et `packaging/CHANGELOG.md`.

## 🇬🇧 How to contribute

- **Report a bug**: open an issue describing what you did, what you expected and what happened (screenshot or error message welcome).
- **Suggest an idea**: open a "Suggestion" issue.
- **Send code**: branch from `main`, keep changes focused, open a pull request explaining why.
- **Translate**: the UI and docs are in French; English translations are a great first contribution.

hopOS is for **authorized** security testing, learning and defense only. Contributions intended for malicious use will be refused. Never commit secrets.

By contributing, you agree that your contribution is licensed under the [GPL-3.0](LICENSE).

# Checklist — Application mobile (OWASP MASVS / MASTG)

## 1. Préparation
- [ ] Appareil de test (rooté / jailbreaké) ou émulateur dédié
- [ ] Proxy (Burp) + certificat installé ; contournement de l'épinglage (Frida, objection)

## 2. Analyse statique
- [ ] Décompilation (jadx, apktool) ; manifeste : permissions, composants exportés, debuggable, allowBackup
- [ ] Secrets dans le code (clés API, URL internes)
- [ ] Bibliothèques obsolètes ou vulnérables

## 3. Stockage
- [ ] Données sensibles en clair (SharedPreferences, SQLite, fichiers, journaux)
- [ ] Keystore / Keychain utilisés correctement
- [ ] Captures d'écran et presse-papiers

## 4. Réseau
- [ ] TLS obligatoire, épinglage, validation des certificats
- [ ] API : mêmes contrôles que la checklist web (IDOR, authentification)

## 5. Plateforme et résilience
- [ ] Liens profonds et intents (injection, redirection)
- [ ] WebViews (JavaScript, accès aux fichiers)
- [ ] Détection root/jailbreak et anti-instrumentation (selon exigences)

## 6. Clôture
- [ ] Preuves horodatées, constats classés, recommandations MASVS

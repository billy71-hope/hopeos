# Checklist — Application web (OWASP WSTG / Top 10)

> Cochez avec `[x]`. Uniquement sur le périmètre autorisé et dans la fenêtre de mission.

## 1. Reconnaissance
- [ ] Périmètre confirmé par écrit (domaines, IP, comptes de test, exclusions)
- [ ] Sous-domaines (crt.sh, amass passif, subfinder)
- [ ] Technologies (whatweb, en-têtes, fichiers JS)
- [ ] robots.txt, sitemap.xml, .well-known, fichiers de sauvegarde
- [ ] Cartographie des points d'entrée (Burp, proxy, crawl authentifié)

## 2. Configuration et déploiement
- [ ] TLS (testssl.sh) : versions, suites, HSTS
- [ ] En-têtes : CSP, X-Content-Type-Options, Referrer-Policy, frame-ancestors
- [ ] Méthodes HTTP, pages d'erreur verbeuses, listing de répertoires
- [ ] Interfaces d'administration exposées

## 3. Authentification et sessions
- [ ] Politique de mot de passe, verrouillage, énumération d'utilisateurs
- [ ] Réinitialisation de mot de passe (jeton, expiration, réutilisation)
- [ ] MFA contournable ?
- [ ] Cookies : HttpOnly, Secure, SameSite ; fixation et expiration de session
- [ ] JWT : algorithme, signature, expiration, clé faible

## 4. Contrôle d'accès
- [ ] IDOR / BOLA sur chaque identifiant d'objet
- [ ] Élévation horizontale et verticale (rôles)
- [ ] Fonctions cachées accessibles directement (API, admin)

## 5. Injections et entrées
- [ ] SQL / NoSQL (sqlmap avec prudence, tests manuels)
- [ ] XSS réfléchi, stocké, DOM
- [ ] Injection de commande, SSTI, LDAP, XPath
- [ ] SSRF (métadonnées cloud, services internes)
- [ ] XXE, désérialisation
- [ ] Téléversement de fichiers (type, extension, contenu, emplacement)

## 6. Logique métier
- [ ] Contournement des étapes, conditions de concurrence (race conditions)
- [ ] Valeurs négatives, quantités, prix, coupons
- [ ] CSRF sur les actions sensibles

## 7. Clôture
- [ ] Preuves capturées (`hopos evidence`) et horodatées
- [ ] Comptes et fichiers de test supprimés
- [ ] Constats classés (CVSS) avec recommandations

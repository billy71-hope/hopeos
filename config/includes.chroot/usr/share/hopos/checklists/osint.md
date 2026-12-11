# Checklist — OSINT (renseignement en sources ouvertes)

> Uniquement dans le cadre d'une mission autorisée (ingénierie sociale, test d'exposition)
> ou sur vous-même. Respectez le RGPD et la loi locale : pas de collecte sur des particuliers
> hors périmètre, minimisation et suppression des données en fin de mission.

## 1. Préparation (OPSEC)
- [ ] Profil réseau adapté, VPN ou Tor (`sudo hopos killswitch on --tor`)
- [ ] Navigateur jetable (`hopos browser --tor`), comptes de recherche dédiés
- [ ] Mission créée : les résultats restent dans le coffre chiffré

## 2. Organisation
- [ ] Domaines et sous-domaines : amass, subfinder, assetfinder, sublist3r, dnsrecon
- [ ] Certificats et historique : crt.sh, waybackurls, getallurls (gau)
- [ ] Services exposés : python3-shodan, httpx-toolkit, naabu, gowitness / eyewitness
- [ ] Documents publics et métadonnées : metagoofil, goofile, exiftool
- [ ] Fuites de code et secrets : trufflehog, gitleaks
- [ ] Cartographie automatisée : spiderfoot, recon-ng, maltego, theharvester

## 3. Personnes (dans le périmètre uniquement)
- [ ] Adresses e-mail : theharvester, emailharvester, h8mail (fuites), holehe
- [ ] Pseudonymes : sherlock, maigret, socialscan
- [ ] Comptes Google : ghunt ; Instagram : instaloader, toutatis
- [ ] Numéros de téléphone : phoneinfoga
- [ ] Photos : métadonnées (exiftool), recherche inversée

## 4. Clôture
- [ ] Sources et horodatage consignés (`hopos note`, `hopos evidence`)
- [ ] Données personnelles hors périmètre supprimées
- [ ] Recommandations : réduction de l'exposition, sensibilisation

# Checklist — Wi-Fi

> Uniquement sur les réseaux listés dans l'autorisation. Le brouillage est illégal.

## 1. Préparation
- [ ] Carte compatible mode moniteur / injection (`iw list`)
- [ ] Mode furtif actif, MAC aléatoire (`hopos leaktest`)
- [ ] Liste des SSID/BSSID autorisés

## 2. Reconnaissance
- [ ] airodump-ng / kismet : réseaux, canaux, clients, chiffrement
- [ ] Réseaux cachés, WPS actif (wash)
- [ ] Points d'accès non autorisés (rogue AP)

## 3. WPA2/WPA3-Personnel
- [ ] Capture de handshake ou PMKID (hcxdumptool), désauthentification ciblée si autorisée
- [ ] Craquage hors ligne (hashcat) avec dictionnaires adaptés au client
- [ ] WPA3 : mode transition, rétrogradation

## 4. Entreprise (802.1X)
- [ ] Méthodes EAP (PEAP, TTLS, TLS)
- [ ] Validation du certificat serveur par les clients (eaphammer, AP malveillant)
- [ ] Capture d'identifiants MSCHAPv2

## 5. Réseau invité et segmentation
- [ ] Isolation des clients
- [ ] Accès au réseau interne depuis l'invité
- [ ] Portail captif contournable

## 6. Clôture
- [ ] Preuves et captures chiffrées dans la mission
- [ ] Recommandations : WPA3, EAP-TLS, segmentation

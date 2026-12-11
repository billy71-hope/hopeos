# Checklist — Active Directory

> Respectez les horaires autorisés : certaines actions (pulvérisation de mots de passe) peuvent verrouiller des comptes.

## 1. Accès initial et reconnaissance
- [ ] Profil réseau « client » (`sudo hopos profile client`) et DNS local
- [ ] Contrôleurs de domaine, nom du domaine, sites (nslookup SRV, nmap)
- [ ] Sessions nulles / invité (SMB, LDAP anonyme, RPC)
- [ ] Signature SMB, LLMNR/NBT-NS/mDNS (Responder en mode analyse d'abord)
- [ ] Partages accessibles, GPP / mots de passe dans SYSVOL

## 2. Énumération authentifiée
- [ ] Collecte BloodHound (SharpHound / bloodhound-python)
- [ ] Utilisateurs, groupes privilégiés, comptes de service, descriptions
- [ ] Politique de mot de passe et de verrouillage
- [ ] Délégations (sans contrainte, contrainte, RBCD)
- [ ] ADCS : modèles vulnérables (Certipy, ESC1 à ESC15)
- [ ] LAPS, gMSA, ACL dangereuses (GenericAll, WriteDACL…)

## 3. Attaques d'identifiants
- [ ] Kerberoasting, AS-REP roasting
- [ ] Pulvérisation de mots de passe (sous le seuil de verrouillage)
- [ ] Relais NTLM (SMB, LDAP, HTTP) si la signature est absente
- [ ] Coercition (PetitPotam, PrinterBug) si autorisée

## 4. Mouvement latéral et élévation
- [ ] Administrateurs locaux réutilisés
- [ ] Chemins BloodHound vers Domain Admins
- [ ] DCSync (uniquement si explicitement autorisé)

## 5. Clôture
- [ ] Identifiants obtenus consignés (`hopos creds add`) puis signalés au client
- [ ] Artefacts, comptes et services créés supprimés
- [ ] Recommandations : tiering, LAPS, signature SMB, désactivation LLMNR

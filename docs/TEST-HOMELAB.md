# Test complet sur le LAN du homelab (avant la v1.0)

À faire sur le PC Windows, branché sur le LAN 192.168.1.0/24 (§ 8). La devbox Oracle ne doit jamais scanner son propre réseau.

## Préparation
- [ ] Récupérer l'exe : artefact `arpent-binaries` du dernier CI vert (onglet Actions) ou `make windows` sur la devbox, puis copier `arpent-windows-amd64.exe` sur une clé USB (renommé `arpent.exe`).
- [ ] Noter l'avertissement SmartScreen / Defender éventuel (texte exact, capture) pour le README.

## Lancement
- [ ] Double-clic : la fenêtre Arpent s'ouvre (pas de console visible, pas de navigateur), `arpent-data/` (avec `webview2/`) est créé à côté de l'exe, rien dans `%APPDATA%\arpent.exe`.
- [ ] Dans la fenêtre : créer un site, lancer un audit (progression), changer de langue, téléchargements (rapport HTML, CSV, PDF « Enregistrer »), affichage du PDF, « Imprimer / PDF », import d'un `.arpent`, lien npcap.com.
- [ ] « Quitter » ferme la fenêtre et arrête le processus ; fermer la fenêtre par la croix aussi (Gestionnaire des tâches : plus d'`arpent.exe`).
- [ ] `arpent.exe ui --browser` : console + navigateur comme avant ; `arpent.exe scan …` depuis un terminal : sortie normale dans le terminal.
- [ ] Pare-feu Windows : une demande d'autorisation apparaît-elle ? (attendu : non, écoute sur 127.0.0.1 seulement).
- [ ] Réglages : technicien, société, logo (`arpent-data/logo.png`), langue des rapports.

## Premier audit (profil standard)
- [ ] Site « Homelab », plage proposée correcte (192.168.1.0/24), confirmation d'autorisation demandée.
- [ ] Durée de l'audit : ……… ; aucun équipement perturbé (Tapo, Shield, imprimante…).
- [ ] Appareils attendus trouvés, avec MAC et fabricant : Proxmox, NAS QNAP, Raspberry Pi, objets Tapo, Shield, box, PC…
- [ ] Appareils silencieux (ni ping ni TCP) trouvés grâce à `SendARP`.
- [ ] Types devinés corrects ? Noter les erreurs (signature à ajouter dans `assets/signatures.yaml`).
- [ ] Noms NetBIOS / mDNS / UPnP présents.
- [ ] Services : interface Proxmox (8006, TLS), QTS du QNAP, SSH du Raspberry Pi, RTSP des caméras…
- [ ] Points d'attention plausibles (pas de faux positif gênant).

## Rapport
- [ ] Rapport HTML en français et en anglais : page de garde, résumé, points, inventaire, annexe.
- [ ] Impression en PDF depuis Edge : sauts de page corrects, logo, couleurs.
- [ ] Exports CSV (ouverture dans Excel : accents, colonnes) et JSON.

## Second audit
- [ ] Débrancher un appareil, en brancher un autre, ouvrir un port (ex. `python -m http.server` sur un PC) puis relancer l'audit.
- [ ] Changements détectés : nouvel appareil, disparu, port ouvert ; bouton « valider » d'un nouvel appareil.
- [ ] CLI : `arpent.exe scan --site Homelab --profile quick`, `arpent.exe show --site Homelab`.

## Mode avancé (Npcap)
- [ ] Sans Npcap : le formulaire d'audit indique « Npcap n'est pas installé » ; `arpent.exe advanced` idem.
- [ ] Installer Npcap (npcap.com), relancer Arpent **en administrateur** : l'option « Mode avancé » apparaît.
- [ ] Audit avancé avec 2 min d'écoute passive : appareils supplémentaires (méthodes `arp-raw`, `passive`), noms DHCP, mêmes ports ouverts qu'en mode standard, durée comparée ; mode « avancé » mentionné dans le rapport.

## Topologie, IPv6, CVE (pistes, 2026-12)
- [ ] `arpent.exe topo --switch <IP du switch> --community <communauté RO> --macs` : voisins LLDP (et CDP si Cisco) cohérents avec le câblage, tables non lues signalées.
- [ ] Mauvaise communauté : « pas de réponse SNMP », code 3 ; la communauté n'apparaît ni dans la sortie ni dans le JSON.
- [ ] `--site Homelab --drawio schema.drawio` : ouverture dans diagrams.net, sous-réseaux, passerelle, liens nommés par port.
- [ ] Audit avec IPv6 actif sur le LAN : colonne/JSON `ipv6` des appareils (adresses globales et lien-local, rattachement par MAC).
- [ ] Service volontairement ancien (ex. conteneur Apache 2.4.49) : point « Vulnérabilité connue possible » (CVE-2021-41773), niveau Attention.

## Bilan
- [ ] Reporter les problèmes en issues GitHub, puis cocher l'étape 11 et taguer `v1.0.0` (le workflow Release publie les binaires).

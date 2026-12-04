# Arpent

**Français** · [English](README.en.md)

[![CI](https://github.com/maxb1906/arpent/actions/workflows/ci.yml/badge.svg)](https://github.com/maxb1906/arpent/actions/workflows/ci.yml)
[![Licence : GPL-3.0](https://img.shields.io/badge/licence-GPL--3.0-blue.svg)](LICENSE)

> **Suite [Géomètre](https://github.com/maxb1906/geometre)** — suite d'audit — réseau, sécurité Windows, Active Directory, applicatif, stockage. Piloté par la console `geometre.exe` (profils « Bilan réseau », « Bilan domaine ») ; reste utilisable seul. Contrat commun des suites : [socle v2](https://github.com/maxb1906/socle/blob/main/CONTRACT.md).

Outil **portable** d'audit et de documentation réseau. Un seul exécutable, **sans installation ni droits administrateur** : lancez-le depuis une clé USB sur un PC branché au réseau, il découvre les appareils, identifie les ports et services ouverts, relève les points d'attention et produit un **rapport d'audit** à remettre au client. Relancé quelques mois plus tard, il met en évidence **ce qui a changé**.

Pensé pour les techniciens, indépendants et MSP qui interviennent dans des PME.

## ⚠️ Cadre légal

Scanner un réseau sans autorisation est **illégal**, en Belgique comme ailleurs. N'utilisez Arpent que sur des réseaux qui vous appartiennent ou pour lesquels vous disposez d'une autorisation explicite du propriétaire. Le premier audit de chaque site exige une confirmation, horodatée et reprise dans le rapport.

## Fonctionnalités

- **Découverte** des appareils : ping (si permis), sondes TCP, requêtes ARP actives sous Windows (`SendARP`, sans Npcap), table ARP du système ; mode avancé facultatif (ARP brut, SYN) avec Npcap sous Windows x64 — indisponible sous Windows ARM64, le reste d'Arpent y fonctionne ; fabricant d'après la base OUI de l'IEEE embarquée ; noms par DNS inverse, NetBIOS, mDNS/Bonjour et UPnP.
- **Scan des ports** TCP à débit limité (profils rapide ≈ 100 ports, standard ≈ 1400, complet 65535) et UDP ciblé (DNS, NetBIOS, SNMP, SSDP, mDNS).
- **Identification des services** : bannières (SSH, FTP, SMTP, POP3, IMAP, Telnet, MySQL, VNC), HTTP (titre, serveur, redirection, favicon), TLS (certificat, expiration, auto-signé, version), SMB (SMBv1, signature), SNMP.
- **Type d'appareil** deviné par signatures (imprimante, NAS, caméra, routeur, hyperviseur, téléphone…).
- **Points d'attention** classés Info / Attention / Critique, expliqués simplement pour le client : Telnet, SMBv1, RDP, admin HTTP sans TLS, certificats expirés, SNMP `public`, bases de données exposées, logiciels anciens…
- **Topologie** (`arpent topo`) : inventaire SNMP v2c en lecture seule des switches désignés (interfaces, voisins **LLDP** et **CDP**, table MAC facultative), schéma **diagrams.net** (`.drawio` : sous-réseaux, passerelles, switches, liens) avec les appareils du dernier audit ; la communauté n'est jamais enregistrée.
- **IPv6** : adresses lues dans la table de voisins du poste (NDP, aucun paquet émis, pas de balayage IPv6) et rattachées aux appareils par MAC.
- **Vulnérabilités connues possibles** : base hors ligne datée (NVD CVSS ≥ 9 et catalogue KEV de la CISA, générée au build) pour OpenSSH, Apache, nginx, lighttpd, vsFTPd, ProFTPD, Dropbear ; niveau plafonné à « Attention » (les distributions rétroportent les correctifs sans changer la version annoncée).
- **Historique par site** et **détection des changements** : nouvel appareil inconnu, appareil disparu, port ouvert ou fermé, version ou certificat modifié, changement d'IP ; liste d'appareils « connus / validés » et annotations.
- **Rapport** HTML autonome (un seul fichier, lisible hors ligne, imprimable en PDF), exports CSV et JSON, en **français ou en anglais** indépendamment de la langue de l'interface ; émetteur et logo personnalisables.
- Interface web **locale** (127.0.0.1 uniquement) : rien n'est exposé sur le réseau audité, rien n'est envoyé sur Internet.

## Démarrage

1. Téléchargez `arpent_<version>_windows_amd64.zip` depuis les [Releases](https://github.com/maxb1906/arpent/releases) et décompressez-le sur une clé USB.
2. **Double-cliquez sur `arpent.exe`** : l'interface s'ouvre dans une fenêtre Arpent (moteur Microsoft Edge WebView2, présent sur Windows 10/11 à jour). Sans WebView2, Arpent ouvre l'interface dans votre navigateur, avec une fenêtre console à garder ouverte ; `arpent.exe ui --browser` force ce mode.
3. Créez un site (le client), lancez un audit, consultez l'inventaire, puis générez le rapport.
4. Fermez la fenêtre Arpent (ou la console en mode navigateur, ou « Quitter » dans l'interface) pour arrêter.

Toutes les données sont dans le dossier `arpent-data/`, **à côté de l'exécutable** : préférences (`config.yaml`), un dossier par site (`sites/<site>/site.db` et `rapports/`) et le profil de la fenêtre (`webview2/`). Rien n'est écrit dans le registre ni dans `%APPDATA%`.

> **Windows bloque l'exe** : l'exécutable n'est pas encore signé. Selon le PC :
> - **SmartScreen** (« Windows a protégé votre ordinateur ») : cliquez sur « Informations complémentaires » puis « Exécuter quand même ».
> - **Contrôle intelligent des applications** (Windows 11) : l'exe est bloqué **sans bouton pour passer outre** ni exception par application. La seule solution est de le désactiver (Sécurité Windows → *Contrôle des applications et du navigateur* → *Paramètres du Contrôle intelligent des applications* → *Désactivé*) ; depuis la mise à jour d'avril 2026 de Windows 11, on peut le réactiver ensuite sans réinstaller Windows. Sinon, utilisez un autre poste ou une VM.
> - Un outil qui scanne le réseau peut aussi être signalé par certains **antivirus**.
>
> Vérifiez l'empreinte avec le fichier `SHA256SUMS` de la release. La signature de code via SignPath Foundation, qui lèvera ces blocages, est en préparation : voir [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).

## Ligne de commande

```
arpent                      # interface web (par défaut)
arpent scan --site "Pharmacie X" --range 192.168.1.0/24 --profile standard
arpent report --site "Pharmacie X" --format html --report-lang en
arpent sites | audits --site … | show --site … | annotate --site … --ip … --label … --known
arpent discover | ports | interfaces | arp --active
arpent topo --switch 192.168.1.2,192.168.1.3 --community lecture --macs --site "Pharmacie X" --drawio schema.drawio
arpent config --technician "Nom" --company "Ma société" --logo logo.png
arpent help                 # toutes les commandes ; arpent <commande> -h pour les options
```

Options globales : `--lang fr|en` et `--data <dossier>` (ou variable `ARPENT_DATA`).

## Ce qu'Arpent fait et ne fait pas

Arpent observe le réseau **depuis un poste, sans identifiants** : il ne tente aucune connexion authentifiée ni exploitation, et ne remplace pas un test d'intrusion. Sans droits administrateur, la découverte repose sur des connexions TCP « complètes » et sur les API du système ; l'adresse MAC n'est connue que pour le sous-réseau local.

## Compilation

Prérequis : [Go](https://go.dev/dl/) (version de `go.mod`). Aucun CGO : la cross-compilation vers Windows fonctionne depuis Linux ou macOS.

```sh
make test        # tests unitaires (avec détecteur de courses)
make windows     # dist/arpent-windows-amd64.exe
make build-all   # windows/amd64, windows/arm64, linux/amd64, linux/arm64, darwin/arm64
```

Les versions sont publiées par GitHub Actions + GoReleaser à chaque tag `vX.Y.Z`.

## Contribuer

- Traductions : `assets/i18n/fr.json` et `en.json` (mêmes clés, vérifié par les tests).
- Règles d'audit : `assets/rules.yaml` ; signatures d'appareils : `assets/signatures.yaml` — modifiables sans toucher au moteur.
- Cadrage et décisions : [docs/STRUCTURE.md](docs/STRUCTURE.md).

## Mode suite (console Géomètre)

`arpent suite info --json` et `arpent suite run --profile <id> --out <dossier> --data <dossier>` implémentent le [contrat suite v1](https://github.com/maxb1906/socle/blob/main/CONTRACT.md) : aucune fenêtre, événements NDJSON sur la sortie standard, rapports natifs et `result.json` dans `--out`, codes de sortie 0 à 4. C'est ainsi que la console [Géomètre](https://github.com/maxb1906/geometre) pilote l'outil, en local ou à distance. La conformité est vérifiée en CI par le kit du socle.

## Licence

[GPL-3.0](LICENSE). La base OUI provient du registre public de l'IEEE.

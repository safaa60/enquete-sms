# J'ai suivi un vrai lien d'arnaque par SMS 🕵️‍♀️

Enquête OSINT **100 % passive** sur un vrai lien d'arnaque en circulation : `regularisation-sante[.]com`, utilisé dans une campagne de faux SMS « Ameli / Assurance Maladie » (« régularisez votre dossier santé sous 24h »).

Aucun faux site n'a été ouvert, aucune donnée saisie, personne contacté. Tous les liens sont désarmés (`hxxp`, `[.]`).

![Infrastructure de l'arnaque](visuels/4-infrastructure.png)

## En bref
| | |
|---|---|
| Domaine acheté | 29 mai 2026, chez Registrar.eu (Pays-Bas), propriétaire masqué |
| Signalé comme phishing | 7 juin 2026, soit **9 jours** plus tard |
| Serveur | 185.242.3.35, Felcloud, Allemagne |
| HTTPS | aucun |
| Antivirus | 12 / 92 le bloquaient |

Deux autres liens suivis pour comparer (un faux Ameli en `.help`, un faux La Poste hébergé gratuitement sur Vercel) : 3 arnaques, 3 façons de se cacher, et 2 sur 3 avaient un cadenas HTTPS valide.

📄 **Le rapport complet : [RAPPORT-enquete.md](RAPPORT-enquete.md)** (sources, schéma, ce qui est vérifié et ce qui ne l'est pas).

## L'outil : `fiche_arnaque.py`
Une commande = la « fiche d'identité » d'un lien d'arnaque. Le script n'ouvre **jamais** le site suspect : il interroge seulement des services publics.

```bash
python3 fiche_arnaque.py "hxxps://lien-du-sms[.]com"
```
Puis ouvre `fiches/<domaine>/fiche.html` dans ton navigateur.

- Python 3.8+ seulement, aucune bibliothèque à installer.
- Sources interrogées : dns.google (DNS), rdap.org (date de création, registrar), ip-api.com + RDAP IP (hébergeur, pays, ASN, contact abus), crt.sh (certificats, sous-domaines), urlscan.io (captures et scans déjà faits, domaines voisins sur la même IP), VirusTotal (facultatif : `export VT_KEY=ta_cle`).
- `--sans-voisins` : plus rapide.
- `--depuis-json cas/regularisation-sante.json` : refait une fiche à partir de données enregistrées (hors ligne).

Exemples de fiches : [fiches-exemples/](fiches-exemples/).

## Honnêteté sur les données
- Le domaine et toutes les valeurs techniques sont réels, tirés de rapports publics (MalwareTips, Gridinsoft) cités dans le rapport.
- Le texte du SMS sur le visuel est **reconstitué** (format type de la campagne) : le texte exact du SMS qui portait ce lien n'est pas public.
- Les domaines sont probablement déjà hors ligne.

## Tu as reçu un SMS louche ?
Ne clique pas. Transfère-le au **33700**. Site suspect : phishing-initiative.fr ou internet-signalement.gouv.fr. Victime : cybermalveillance.gouv.fr.

Licence MIT.

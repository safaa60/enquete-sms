# Enquête : j'ai suivi un vrai SMS d'arnaque (faux Ameli)

*Analyse 100 % passive, faite le 17 décembre 2026. Aucun faux site n'a été ouvert, aucune donnée saisie, personne contacté. Liens désarmés (`hxxp`, `[.]`).*

## 1. Le SMS

Campagne de faux SMS « Ameli / Assurance Maladie » qui demande de « régulariser » ou « mettre à jour » son dossier santé sous 24 h, sinon on perd ses remboursements. Ce type de SMS est signalé en continu sur le forum officiel ameli (ex. en 2024 : « AMELI : Ré-actualiser vos informations avant le 08/11/2024 pour conserver vos droits sociaux. Via : formulaire-infosante[.]info »).

Le lien suivi : **regularisation-sante[.]com**.
⚠️ Le texte du SMS sur le visuel 1 est **reconstitué** (format type de la campagne). Le domaine, lui, est réel et signalé publiquement.

## 2. Fiche d'identité de regularisation-sante[.]com

| Élément | Valeur | Source |
|---|---|---|
| Créé le | 29 mai 2026 (expire le 29 mai 2027) | MalwareTips |
| Registrar | Hosting Concepts B.V. d/b/a Registrar.eu (Pays-Bas) | MalwareTips |
| Propriétaire | masqué (RGPD / privacy) | MalwareTips |
| IP | 185.242.3.35 | MalwareTips |
| Hébergeur | Felcloud, datacenter, Allemagne | MalwareTips |
| HTTPS | aucun certificat | MalwareTips |
| Antivirus | 12 / 92 (11 malveillant, 1 suspect), contrôle du 7 juin 2026 | MalwareTips |
| Durée avant signalement | **9 jours** (29 mai → 7 juin) | calcul |

Rapport public : https://tools.malwaretips.com/url-scan/regularisation-sante.com

## 3. Schéma de l'infrastructure

```
 SMS « AMELI » envoyé en masse
          │
          ▼
 regularisation-sante[.]com ── acheté chez Registrar.eu (NL), créé le 29/05/2026
          │ (DNS : nom → IP)
          ▼
 185.242.3.35 ── serveur loué chez Felcloud (DE)
          │
          ▼
 faux formulaire « santé » → identité + carte bancaire → fraude
```

Version visuelle : `visuels/4-infrastructure.png`.

**3 points de coupure** : le registrar (peut suspendre le nom), l'hébergeur (peut couper le serveur), l'opérateur qui envoie les SMS (signalement au 33700).

## 4. Deux autres liens suivis pour comparer

| | regularisation-sante[.]com | information-ameli[.]help | laposte-reprogrammerlalivraison[.]vercel[.]app |
|---|---|---|---|
| Marque imitée | Ameli | Ameli | La Poste (livraison) |
| Création | 29/05/2026 | 10/06/2026 | inconnue (sous-domaine gratuit) |
| Registrar | Registrar.eu | Dynadot (NS ns1/ns2.dyna-ns.net) | aucun (Vercel) |
| Serveur | 185.242.3.35 · Felcloud · DE | 45.74.47.19 · SLAYER GROUP LIMITED · AS213441 · Francfort, DE | 64.29.17.131 · CDN Vercel · US |
| HTTPS | non | oui, émis le jour de la création (10/06 → 08/09/2026) | oui, certificat *.vercel.app (Google Trust Services WR1) |
| Détections | 12/92 (MalwareTips) | 17/33 (Gridinsoft) | 13/92 (MalwareTips), Google Safe Browsing |
| État au scan | page non capturée | erreur 503 | 404, déjà supprimé |

Sources :
- https://fr.gridinsoft.com/online-virus-scanner/url/information_ameli-help (rapport du 24 juillet 2026)
- https://tools.malwaretips.com/url-scan/laposte-reprogrammerlalivraison.vercel.app (contrôle du 18 août 2026)

**Ce qu'on en retient**
1. Ces domaines sont jetables : quelques jours à quelques semaines de vie.
2. Trois « recettes » : serveur loué pas cher sans HTTPS, extension exotique (.help) avec HTTPS dès le 1er jour, hébergement gratuit (Vercel) avec le certificat de la plateforme.
3. Le cadenas HTTPS ne prouve rien : 2 sur 3 en avaient un valide.
4. Les serveurs sont hors de France alors que les marques imitées sont françaises.

## 5. Ce qui est réel / ce qui n'a pas pu être vérifié

**Réel (rapports publics tiers, cités)** : les 3 domaines, leurs dates, registrars, IP, hébergeurs, pays, certificats, nombres de détections.

**Pas vérifié par moi** :
- Je n'ai pas pu interroger directement RDAP, DNS, crt.sh, urlscan ni VirusTotal : le réseau de mon environnement d'analyse bloque ces services. Toutes les valeurs viennent de MalwareTips et Gridinsoft. Le script fait ces requêtes lui-même : relance-le chez toi pour confirmer.
- Le texte exact du SMS qui pointait vers regularisation-sante[.]com n'est pas public : le texte du visuel est reconstitué.
- Le contenu exact de la page (ce que le formulaire demandait) n'a pas été capturé publiquement. « Identité + carte bancaire » est ce que demandent habituellement ces faux sites Ameli, pas une observation sur ce site précis.
- Aucun lien prouvé entre les 3 domaines (pas la même IP, pas le même registrar) : ce sont 3 exemples de la même famille d'arnaque, pas une seule bande.
- Les domaines sont probablement déjà morts aujourd'hui.

## 6. Signaler
SMS : transférer au **33700**. Site : phishing-initiative.fr ou internet-signalement.gouv.fr. Victime : cybermalveillance.gouv.fr.

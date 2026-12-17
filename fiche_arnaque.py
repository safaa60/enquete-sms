#!/usr/bin/env python3
"""
fiche_arnaque.py : « fiche d'identité » d'un lien d'arnaque (SMS, mail...)

    python3 fiche_arnaque.py "https://lien-du-sms.example/xyz"

ANALYSE 100 % PASSIVE : le script n'ouvre JAMAIS le faux site.
Il interroge seulement des services publics tiers :
  - DNS      : dns.google (DNS-over-HTTPS)
  - Domaine  : rdap.org (le « whois » moderne) -> date de création, registrar
  - Serveur  : rdap.org/ip + ip-api.com -> hébergeur, pays, ASN
  - Certificats : crt.sh (Certificate Transparency) -> 1er certificat, sous-domaines
  - Captures : urlscan.io (scans déjà faits par d'autres) -> capture d'écran, voisins sur la même IP
  - VirusTotal (optionnel, clé gratuite) : export VT_KEY=xxxx

Résultat dans ./fiches/<domaine>/ : fiche.html (à ouvrir), fiche.json, fiche.md,
et capture.png si urlscan a déjà une capture.

Aucune dépendance : Python 3.8+ seulement.
Licence MIT.
"""
import argparse
import datetime as dt
import html
import ipaddress
import json
import os
import re
import sys
import urllib.parse
import urllib.request

UA = "fiche-arnaque/1.0 (analyse passive)"
TIMEOUT = 20

# Mots que les arnaqueurs mettent dans leurs domaines pour faire « officiel »
MARQUES = {
    "ameli": "Assurance Maladie", "vitale": "Assurance Maladie", "sante": "Assurance Maladie",
    "cpam": "Assurance Maladie", "laposte": "La Poste", "colis": "Livraison (colis)",
    "colissimo": "La Poste", "chronopost": "Chronopost", "mondialrelay": "Mondial Relay",
    "relay": "Mondial Relay", "dhl": "DHL", "ups": "UPS", "antai": "ANTAI (amendes)",
    "amende": "ANTAI (amendes)", "critair": "Crit'Air", "impot": "Impôts (DGFiP)",
    "dgfip": "Impôts (DGFiP)", "gouv": "Site public", "caf": "CAF", "urssaf": "URSSAF",
    "francetravail": "France Travail", "cpf": "Mon Compte Formation", "banque": "Banque",
    "postale": "La Banque Postale", "credit": "Banque", "netflix": "Netflix",
    "orange": "Orange", "sfr": "SFR", "free": "Free", "bouygues": "Bouygues",
    "edf": "EDF", "engie": "Engie", "paypal": "PayPal", "vinted": "Vinted",
    "leboncoin": "Leboncoin", "ants": "ANTS",
}
MOTS_PRESSION = ["regularis", "verif", "valid", "confirm", "suspen", "bloqu", "renouvel",
                 "mise-a-jour", "maj", "dossier", "rembours", "paiement", "frais",
                 "livraison", "reprogramm", "securite", "alerte", "info"]
HEBERGEURS_GRATUITS = ["vercel.app", "netlify.app", "pages.dev", "workers.dev", "github.io",
                       "web.app", "firebaseapp.com", "glitch.me", "weebly.com", "wixsite.com",
                       "mystrikingly.com", "edgeone.app", "onrender.com", "herokuapp.com",
                       "blogspot.com", "sites.google.com", "000webhostapp.com", "r2.dev",
                       "sslip.io", "ngrok-free.app", "trycloudflare.com"]
TLD_A_RISQUE = {"help", "info", "top", "xyz", "icu", "cfd", "sbs", "click", "live", "online",
                "site", "shop", "store", "vip", "cc", "buzz", "rest", "lat", "bond", "life"}
# suffixes publics à deux niveaux (liste courte, suffisante pour les cas FR courants)
SUFFIXES_DOUBLES = {"co.uk", "com.fr", "asso.fr", "gouv.fr", "com.br", "co.za", "com.au"}


# --------------------------------------------------------------------------- utilitaires
def get_json(url, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json",
                                               **(headers or {})})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def get_bytes(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.read()


def essai(nom, fonction, erreurs):
    """Lance une étape ; si le service ne répond pas, on note l'erreur et on continue."""
    try:
        return fonction()
    except Exception as e:  # noqa: BLE001 - on veut une fiche même incomplète
        erreurs.append(f"{nom} : {type(e).__name__} {e}")
        return None


def desarmer(texte):
    """Rend un lien non cliquable : https -> hxxps, . -> [.]"""
    if not texte:
        return texte
    return texte.replace("http", "hxxp").replace(".", "[.]")


def parse_date(s):
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            d = dt.datetime.fromisoformat(s) if fmt is None else dt.datetime.strptime(s[:19], fmt)
            if d.tzinfo is None:
                d = d.replace(tzinfo=dt.timezone.utc)
            return d
        except ValueError:
            continue
    return None


def jours_entre(a, b):
    if not a or not b:
        return None
    return (b - a).days


# --------------------------------------------------------------------------- découpage
def analyser_url(url):
    if "://" not in url:
        url = "http://" + url
    url = url.replace("hxxp", "http").replace("[.]", ".")
    p = urllib.parse.urlsplit(url)
    hote = (p.hostname or "").lower().rstrip(".")
    labels = hote.split(".")
    n = 3 if ".".join(labels[-2:]) in SUFFIXES_DOUBLES else 2
    domaine = ".".join(labels[-n:]) if len(labels) >= n else hote
    for h in HEBERGEURS_GRATUITS:  # sur vercel.app etc., le « domaine » utile est le sous-domaine
        if hote.endswith("." + h):
            domaine = hote
    return {"url": url, "hote": hote, "domaine": domaine, "tld": labels[-1] if labels else "",
            "chemin": p.path or "/"}


# --------------------------------------------------------------------------- collecte
def dns(nom, type_):
    d = get_json(f"https://dns.google/resolve?name={urllib.parse.quote(nom)}&type={type_}")
    return [a["data"].rstrip(".") for a in d.get("Answer", []) if a.get("type") ==
            {"A": 1, "NS": 2, "MX": 15, "AAAA": 28, "CNAME": 5, "TXT": 16}[type_]]


def rdap_domaine(domaine):
    d = get_json(f"https://rdap.org/domain/{domaine}")
    return extraire_rdap_domaine(d)


def extraire_rdap_domaine(d):
    ev = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
    registrar = None
    abuse = None
    for ent in d.get("entities", []):
        if "registrar" in ent.get("roles", []):
            registrar = vcard_nom(ent) or ent.get("handle")
            for sub in ent.get("entities", []):
                if "abuse" in sub.get("roles", []):
                    abuse = vcard_champ(sub, "email")
    return {
        "creation": ev.get("registration"),
        "expiration": ev.get("expiration"),
        "maj": ev.get("last changed"),
        "registrar": registrar,
        "abuse_registrar": abuse,
        "statut": d.get("status", []),
        "ns": [n.get("ldhName", "").lower() for n in d.get("nameservers", [])],
    }


def vcard_champ(ent, champ):
    for item in (ent.get("vcardArray") or [None, []])[1]:
        if item and item[0] == champ:
            return item[3]
    return None


def vcard_nom(ent):
    return vcard_champ(ent, "fn")


def info_ip(ip):
    res = {"ip": ip}
    try:
        g = get_json(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,org,as,hosting")
        if g.get("status") == "success":
            res.update({"pays": g.get("country"), "code_pays": g.get("countryCode"),
                        "ville": g.get("city"), "fai": g.get("isp"), "org": g.get("org"),
                        "asn": g.get("as"), "hebergement": g.get("hosting")})
    except Exception as e:  # noqa: BLE001
        res["erreur_geo"] = str(e)
    try:
        r = get_json(f"https://rdap.org/ip/{ip}")
        res["reseau"] = r.get("name")
        res["plage"] = f'{r.get("startAddress")} - {r.get("endAddress")}'
        for ent in r.get("entities", []):
            if "abuse" in ent.get("roles", []):
                res["abuse_hebergeur"] = vcard_champ(ent, "email")
            for sub in ent.get("entities", []):
                if "abuse" in sub.get("roles", []):
                    res["abuse_hebergeur"] = vcard_champ(sub, "email")
    except Exception as e:  # noqa: BLE001
        res["erreur_rdap_ip"] = str(e)
    return res


def certificats(domaine):
    d = get_json(f"https://crt.sh/?q=%25.{urllib.parse.quote(domaine)}&output=json")
    return extraire_crtsh(d, domaine)


def extraire_crtsh(lignes, domaine):
    noms, certs = set(), []
    for c in lignes:
        for n in (c.get("name_value") or "").split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n.endswith(domaine):
                noms.add(n)
        certs.append({"emis": c.get("not_before"), "expire": c.get("not_after"),
                      "emetteur": re.sub(r".*O=([^,]+).*", r"\1", c.get("issuer_name") or "")})
    certs.sort(key=lambda c: c["emis"] or "")
    return {"nombre": len(certs), "premier": certs[0] if certs else None,
            "dernier": certs[-1] if certs else None, "sous_domaines": sorted(noms)[:40]}


def urlscan(requete):
    q = urllib.parse.quote(requete)
    h = {"API-Key": os.environ["URLSCAN_KEY"]} if os.environ.get("URLSCAN_KEY") else None
    return get_json(f"https://urlscan.io/api/v1/search/?q={q}&size=100", h)


def extraire_urlscan(d, domaine):
    res = d.get("results", [])
    scans = [{"date": r.get("task", {}).get("time"), "url": r.get("task", {}).get("url"),
              "ip": r.get("page", {}).get("ip"), "asn": r.get("page", {}).get("asnname"),
              "pays": r.get("page", {}).get("country"), "titre": r.get("page", {}).get("title"),
              "capture": r.get("screenshot"), "rapport": r.get("result", "").replace("/api/v1", "")}
             for r in res]
    scans.sort(key=lambda s: s["date"] or "")
    return {"nombre": len(scans), "premier": scans[0] if scans else None,
            "dernier": scans[-1] if scans else None, "scans": scans[-10:]}


def voisins(ip, domaine):
    d = urlscan(f"page.ip:{ip}")
    doms = {}
    for r in d.get("results", []):
        dom = (r.get("page", {}).get("domain") or "").lower()
        if dom and not dom.endswith(domaine):
            doms[dom] = max(doms.get(dom, ""), r.get("task", {}).get("time") or "")
    return sorted(doms, key=lambda k: doms[k], reverse=True)[:25]


def virustotal(domaine):
    cle = os.environ.get("VT_KEY")
    if not cle:
        return None
    d = get_json(f"https://www.virustotal.com/api/v3/domains/{domaine}", {"x-apikey": cle})
    st = d.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {"malveillant": st.get("malicious", 0), "suspect": st.get("suspicious", 0),
            "total": sum(st.values()) if st else 0}


# --------------------------------------------------------------------------- indicateurs
def indicateurs(f):
    """Liste de signaux d'alerte lisibles par tout le monde + score sur 100."""
    sig = []
    nom = f["cible"]["domaine"].replace("-", "").replace(".", "")
    marques = sorted({v for k, v in MARQUES.items() if k in nom})
    if marques:
        sig.append(("rouge", f"Le nom imite : {', '.join(marques)}"))
    if any(m in f["cible"]["domaine"] for m in MOTS_PRESSION):
        sig.append(("orange", "Le nom contient un mot qui met la pression (régulariser, vérifier...)"))
    if any(f["cible"]["hote"].endswith(h) for h in HEBERGEURS_GRATUITS):
        sig.append(("orange", "Hébergé sur une plateforme gratuite (mise en ligne en 1 minute)"))
    if f["cible"]["tld"] in TLD_A_RISQUE:
        sig.append(("orange", f"Extension .{f['cible']['tld']} très utilisée pour les arnaques"))
    age = f.get("age_jours")
    if age is not None:
        if age < 30:
            sig.append(("rouge", f"Domaine créé il y a seulement {age} jours"))
        elif age < 180:
            sig.append(("orange", f"Domaine jeune ({age} jours)"))
    vie = f.get("jours_creation_avant_signalement")
    if vie is not None and vie < 30:
        sig.append(("rouge", f"Signalé {vie} jours après sa création : domaine jetable"))
    srv = f.get("serveur") or {}
    if srv.get("code_pays") and srv["code_pays"] != "FR":
        sig.append(("orange", f"Serveur hors de France ({srv.get('pays')}) pour un service français"))
    if f.get("https") is False:
        sig.append(("orange", "Pas de certificat HTTPS"))
    vt = f.get("virustotal") or {}
    if vt.get("malveillant"):
        sig.append(("rouge", f"{vt['malveillant']}/{vt['total']} antivirus le classent malveillant"))
    poids = {"rouge": 25, "orange": 10}
    score = min(100, sum(poids[c] for c, _ in sig))
    return sig, score


# --------------------------------------------------------------------------- fiche
def enqueter(url, voisinage=True):
    cible = analyser_url(url)
    dom, hote = cible["domaine"], cible["hote"]
    err = []
    f = {"genere_le": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
         "cible": cible, "erreurs": err, "sources": ["dns.google", "rdap.org", "ip-api.com",
                                                      "crt.sh", "urlscan.io"]}
    f["dns"] = {t: essai(f"DNS {t}", lambda t=t: dns(hote if t in "A AAAA CNAME" else dom, t), err)
                for t in ("A", "AAAA", "CNAME", "NS", "MX")}
    f["domaine"] = essai("RDAP domaine", lambda: rdap_domaine(dom), err)
    ips = [i for i in (f["dns"].get("A") or []) if est_ip(i)]
    f["serveur"] = essai("IP", lambda: info_ip(ips[0]), err) if ips else None
    f["certificats"] = essai("crt.sh", lambda: certificats(dom), err)
    us = essai("urlscan", lambda: urlscan(f"domain:{dom}"), err)
    f["urlscan"] = extraire_urlscan(us, dom) if us else None
    if voisinage and ips:
        f["voisins_meme_ip"] = essai("urlscan voisins", lambda: voisins(ips[0], dom), err)
    f["virustotal"] = essai("VirusTotal", lambda: virustotal(dom), err)
    completer(f)
    return f


def est_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def completer(f):
    """Calculs dérivés (âge, durée de vie...). Utilisé aussi par --depuis-json."""
    now = dt.datetime.now(dt.timezone.utc)
    cre = parse_date((f.get("domaine") or {}).get("creation"))
    f["age_jours"] = jours_entre(cre, now)
    premier_signal = None
    if f.get("urlscan") and f["urlscan"].get("premier"):
        premier_signal = parse_date(f["urlscan"]["premier"]["date"])
    premier_signal = parse_date(f.get("premier_signalement")) or premier_signal
    f["jours_creation_avant_signalement"] = jours_entre(cre, premier_signal)
    cert = (f.get("certificats") or {}).get("premier")
    if "https" not in f:
        f["https"] = bool(cert) if f.get("certificats") is not None else None
    f["jours_creation_avant_certificat"] = jours_entre(cre, parse_date(cert["emis"])) if cert else None
    sig, score = indicateurs(f)
    f["signaux"] = [{"niveau": c, "texte": t} for c, t in sig]
    f["score_risque"] = score


# --------------------------------------------------------------------------- rendu
def ligne(cle, val):
    if val in (None, "", [], {}):
        val = "—"
    if isinstance(val, list):
        val = ", ".join(map(str, val))
    return f"<tr><th>{html.escape(cle)}</th><td>{html.escape(str(val))}</td></tr>"


def rendu_html(f):
    c, d, s = f["cible"], f.get("domaine") or {}, f.get("serveur") or {}
    cert, us = f.get("certificats") or {}, f.get("urlscan") or {}
    sigs = "".join(f'<li class="{x["niveau"]}">{html.escape(x["texte"])}</li>' for x in f["signaux"])
    voisins_html = "".join(f"<li>{html.escape(desarmer(v))}</li>" for v in (f.get("voisins_meme_ip") or [])) or "<li>—</li>"
    capture = '<img src="capture.png" alt="capture urlscan">' if f.get("capture_locale") else \
        "<p class='mut'>Pas de capture disponible (aucun scan public trouvé).</p>"
    sources = "".join(f"<li>{html.escape(x)}</li>" for x in f.get("sources", []))
    erreurs = "".join(f"<li>{html.escape(x)}</li>" for x in f.get("erreurs", [])) or "<li>aucune</li>"
    return f"""<!doctype html><html lang="fr"><meta charset="utf-8">
<title>Fiche arnaque : {html.escape(desarmer(c['domaine']))}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{{background:#05080a;color:#d6f5e3;font:15px/1.5 "JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;margin:0;padding:32px}}
.w{{max-width:980px;margin:auto}} h1{{color:#39ff88;font-size:26px;margin:0 0 4px}} h2{{color:#39ff88;font-size:15px;
text-transform:uppercase;letter-spacing:.15em;border-bottom:1px solid #12331f;padding-bottom:6px;margin-top:28px}}
.mut{{color:#6f8f7d}} .score{{font-size:48px;color:#ff4d5e;font-weight:700}} .grid{{display:grid;grid-template-columns:1fr 1fr;gap:24px}}
table{{width:100%;border-collapse:collapse}} th{{text-align:left;color:#6f8f7d;font-weight:400;width:42%;padding:4px 8px 4px 0;vertical-align:top}}
td{{padding:4px 0;word-break:break-all}} ul{{padding-left:18px}} li.rouge{{color:#ff4d5e}} li.orange{{color:#ffb347}}
img{{max-width:100%;border:1px solid #12331f;border-radius:6px}} .card{{background:#0a1410;border:1px solid #12331f;border-radius:10px;padding:16px 20px}}
</style><div class="w">
<p class="mut">FICHE D'IDENTITÉ D'UNE ARNAQUE · analyse passive · {html.escape(f['genere_le'])}</p>
<h1>{html.escape(desarmer(c['domaine']))}</h1>
<p class="mut">Lien analysé : {html.escape(desarmer(c['url']))}</p>
<div class="grid"><div class="card"><div class="mut">Score de risque</div><div class="score">{f['score_risque']}/100</div></div>
<div class="card"><div class="mut">Signaux d'alerte</div><ul>{sigs or '<li>aucun</li>'}</ul></div></div>
<h2>Le domaine (RDAP / whois)</h2><table>
{ligne("Créé le", d.get("creation"))}{ligne("Âge aujourd'hui (jours)", f.get("age_jours"))}
{ligne("Signalé combien de jours après sa création", f.get("jours_creation_avant_signalement"))}
{ligne("Expire le", d.get("expiration"))}{ligne("Registrar (vendeur du nom)", d.get("registrar"))}
{ligne("Contact abus du registrar", d.get("abuse_registrar"))}{ligne("Serveurs DNS", d.get("ns") or (f.get("dns") or {}).get("NS"))}</table>
<h2>Le serveur</h2><table>
{ligne("Adresse IP", s.get("ip"))}{ligne("Hébergeur", s.get("org") or s.get("fai"))}{ligne("ASN", s.get("asn"))}
{ligne("Pays / ville", " / ".join(x for x in (s.get("pays"), s.get("ville")) if x))}{ligne("Réseau", s.get("reseau"))}
{ligne("Contact abus de l'hébergeur", s.get("abuse_hebergeur"))}</table>
<h2>Les certificats HTTPS (Certificate Transparency)</h2><table>
{ligne("Nombre de certificats", cert.get("nombre"))}{ligne("Premier certificat émis le", (cert.get("premier") or {}).get("emis"))}
{ligne("Émetteur", (cert.get("premier") or {}).get("emetteur"))}{ligne("Sous-domaines vus", [desarmer(x) for x in cert.get("sous_domaines", [])])}</table>
<h2>Déjà vu par d'autres (urlscan.io)</h2><table>
{ligne("Nombre de scans publics", us.get("nombre"))}{ligne("Premier scan", (us.get("premier") or {}).get("date"))}
{ligne("Titre de la page", (us.get("dernier") or {}).get("titre"))}{ligne("Rapport", (us.get("dernier") or {}).get("rapport"))}</table>
{capture}
<h2>Autres domaines sur la même IP</h2><ul>{voisins_html}</ul>
<h2>Sources</h2><ul>{sources}</ul>
<h2>Ce qui n'a pas pu être vérifié</h2><ul>{erreurs}</ul>
<p class="mut">Aucune requête n'a été envoyée au site suspect. Liens désarmés (hxxp, [.]).
Signaler : 33700 (SMS), phishing-initiative.fr, internet-signalement.gouv.fr</p></div></html>"""


def rendu_md(f):
    c, d, s = f["cible"], f.get("domaine") or {}, f.get("serveur") or {}
    out = [f"# Fiche arnaque : {desarmer(c['domaine'])}", "",
           f"- Score de risque : **{f['score_risque']}/100**",
           f"- Créé le : {d.get('creation') or '—'} (âge {f.get('age_jours') or '—'} jours)",
           f"- Registrar : {d.get('registrar') or '—'}",
           f"- Serveur : {s.get('ip') or '—'} · {s.get('org') or s.get('fai') or '—'} · {s.get('pays') or '—'}",
           "", "## Signaux", *[f"- {x['texte']}" for x in f["signaux"]],
           "", "## Non vérifié", *([f"- {e}" for e in f.get("erreurs", [])] or ["- rien"])]
    return "\n".join(out) + "\n"


def ecrire(f, racine):
    dossier = os.path.join(racine, f["cible"]["domaine"].replace("/", "_"))
    os.makedirs(dossier, exist_ok=True)
    cap = ((f.get("urlscan") or {}).get("dernier") or {}).get("capture")
    if cap and cap.startswith("https://urlscan.io/"):
        # capture prise par urlscan : on la télécharge chez urlscan, pas chez l'arnaqueur
        try:
            with open(os.path.join(dossier, "capture.png"), "wb") as fh:
                fh.write(get_bytes(cap))
            f["capture_locale"] = True
        except Exception as e:  # noqa: BLE001
            f["erreurs"].append(f"capture urlscan : {e}")
    with open(os.path.join(dossier, "fiche.json"), "w", encoding="utf-8") as fh:
        json.dump(f, fh, ensure_ascii=False, indent=2)
    with open(os.path.join(dossier, "fiche.html"), "w", encoding="utf-8") as fh:
        fh.write(rendu_html(f))
    with open(os.path.join(dossier, "fiche.md"), "w", encoding="utf-8") as fh:
        fh.write(rendu_md(f))
    return dossier


def main():
    ap = argparse.ArgumentParser(description="Fiche d'identité d'un lien d'arnaque (analyse passive).")
    ap.add_argument("url", nargs="?", help="le lien reçu par SMS (désarmé hxxp/[.] accepté)")
    ap.add_argument("--sortie", default="fiches", help="dossier de sortie (défaut : ./fiches)")
    ap.add_argument("--sans-voisins", action="store_true", help="ne pas chercher les domaines voisins")
    ap.add_argument("--depuis-json", help="refaire la fiche HTML à partir d'un fiche.json (hors ligne)")
    a = ap.parse_args()
    if a.depuis_json:
        with open(a.depuis_json, encoding="utf-8") as fh:
            f = json.load(fh)
        f.setdefault("erreurs", [])
        completer(f)
    elif a.url:
        print(f"[*] Enquête passive sur {desarmer(a.url)} (le site n'est jamais ouvert)")
        f = enqueter(a.url, voisinage=not a.sans_voisins)
    else:
        ap.print_help()
        sys.exit(1)
    dossier = ecrire(f, a.sortie)
    print(f"[+] Score de risque : {f['score_risque']}/100")
    for x in f["signaux"]:
        print(f"    - {x['texte']}")
    if f["erreurs"]:
        print(f"[!] {len(f['erreurs'])} source(s) n'ont pas répondu, voir la fiche")
    print(f"[+] Fiche : {os.path.join(dossier, 'fiche.html')}")


if __name__ == "__main__":
    main()

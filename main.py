"""Scam-Guard Pro – FastAPI Backend"""
import re
import socket
import datetime
from urllib.parse import urlparse

import whois
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

app = FastAPI(title="Scam-Guard Pro")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── Bekannte Scam-Muster ────────────────────────────────────────────────────
SCAM_KEYWORDS = [
    "cipher ai", "trading bot", "profit ai", "cryptobot", "ai-trading",
    "bitprofit", "bitcode", "bitcoin profit", "crypto genius", "quantum ai",
    "immediate edge", "bitcoin revolution", "cryptosoft", "bitcoin era",
    "oil profit", "tesla coin", "elon-invest", "crypto bank",
    "1000x-profit", "autotrader", "fx-robot", "forexbot",
]

SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".loan", ".trade", ".win",
                   ".gq", ".ml", ".cf", ".ga", ".tk"]

BLACKLIST_DOMAINS = [
    "cipher-ai.com", "immediate-edge.co", "bitcode-prime.cc",
    "quantum-ai-trading.com", "oil-profit.com",
]

SCAM_BESCHREIBUNGEN = {
    # Bekannte Domains
    "oil-profit.com": {
        "titel": "Oil Profit – Fake Trading-Bot",
        "was": "Behauptet, automatisch mit Öl-Futures und Krypto zu handeln und täglich 3.000 € zu erwirtschaften.",
        "wie": [
            "Du zahlst einen 'Mindestbetrag' (meist 250 €) ein.",
            "Das Dashboard zeigt gefälschte Gewinne – alles Simulation.",
            "Bei Auszahlungsanfrage kommen plötzlich 'Gebühren' oder 'Steuern'.",
            "Nach Zahlung folgt die nächste Ausrede – bis das Konto gesperrt wird.",
        ],
        "hinweis": "Von der BaFin als unseriöser Anbieter gelistet. Kein echtes Handelsunternehmen.",
    },
    "immediate-edge.co": {
        "titel": "Immediate Edge – Crypto-Scam",
        "was": "Behauptet, ein 'revolutionärer' KI-Trading-Bot für Kryptowährungen zu sein.",
        "wie": [
            "Wirbt mit gefälschten Testimonials bekannter Personen (Elon Musk, Höhle der Löwen).",
            "Mindesteinzahlung 250 € – danach identisches Schema wie Oil Profit.",
            "Kontakt zum 'Broker' bricht ab sobald Auszahlung beantragt wird.",
        ],
        "hinweis": "Mehrfach in europäischen Medien als Betrug dokumentiert. Keine Zulassung als Finanzdienstleister.",
    },
    "bitcode-prime.cc": {
        "titel": "Bitcode Prime – Bitcoin-Betrug",
        "was": "Vorgetäuschte Bitcoin-Handelsplattform mit 'automatischem Gewinn-Algorithmus'.",
        "wie": [
            "Einzahlung 250 €, gefälschte Gewinn-Anzeigen, Auszahlung verweigert.",
            "Oft über Social-Media-Werbung oder WhatsApp-Gruppen verbreitet.",
        ],
        "hinweis": ".cc-Domain typisch für Offshore-Betrieb ohne regulatorische Aufsicht.",
    },
    "quantum-ai-trading.com": {
        "titel": "Quantum AI – KI-Trading-Fake",
        "was": "Nutzt den Begriff 'Quantum AI' und Elon Musks Namen als falsches Testimonial.",
        "wie": [
            "Verspricht 'revolutionäre KI-Technologie' für risikofreie Gewinne.",
            "Gleicher Ablauf: Einzahlung → gefälschte Gewinne → Auszahlung verweigert.",
        ],
        "hinweis": "Elon Musk hat offiziell bestätigt, niemals für solche Plattformen geworben zu haben.",
    },
    "cipher-ai.com": {
        "titel": "Cipher AI – Fake KI-Investment",
        "was": "Behauptet, mit 'fortschrittlicher KI' automatisch Gewinne zu erzielen.",
        "wie": [
            "Ähnliches Schema: Einzahlung, gefälschtes Dashboard, keine Auszahlung.",
            "Oft mit Zeitdruck-Taktik: 'Nur noch 3 Plätze frei!'",
        ],
        "hinweis": "Keine Regulierung, keine Impressumspflicht erfüllt, Kontakt nur per Online-Formular.",
    },
    # Generische Keyword-Beschreibungen
    "_crypto_trading_generic": {
        "titel": "Verdächtiger Crypto-Trading-Dienst",
        "was": "Diese Seite verwendet typische Begriffe bekannter Krypto-Betrugsmaschen.",
        "wie": [
            "Verspricht hohe automatische Gewinne durch Trading-Bots oder KI.",
            "Fordert Mindesteinzahlung (oft 250 €).",
            "Zeigt gefälschte Gewinne, verweigert Auszahlungen.",
        ],
        "hinweis": "Grundregel: Seriöse Finanzdienstleister versprechen keine garantierten Gewinne.",
    },
}

# ─── Hilfs-Funktionen ────────────────────────────────────────────────────────

def clean_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def get_domain(url: str) -> str:
    return urlparse(url).netloc.lower().lstrip("www.")


def check_whois(domain: str) -> dict:
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if created is None:
            return {"alter_tage": None, "registrar": w.registrar or "Unbekannt", "fehler": False}
        alter = (datetime.datetime.utcnow() - created).days
        return {"alter_tage": alter, "registrar": w.registrar or "Unbekannt", "fehler": False}
    except Exception as e:
        return {"alter_tage": None, "registrar": "Nicht abrufbar", "fehler": True, "msg": str(e)}


def check_ip(domain: str) -> dict:
    try:
        ip = socket.gethostbyname(domain)
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=country,city,org,isp", timeout=5)
        data = r.json() if r.status_code == 200 else {}
        cloudflare = "cloudflare" in data.get("org", "").lower() or "cloudflare" in data.get("isp", "").lower()
        return {
            "ip": ip,
            "land": data.get("country", "Unbekannt"),
            "stadt": data.get("city", ""),
            "anbieter": data.get("org", "Unbekannt"),
            "cloudflare": cloudflare,
        }
    except Exception as e:
        return {"ip": "n/a", "land": "n/a", "anbieter": "n/a", "cloudflare": False, "fehler": str(e)}


def check_impressum(url: str) -> dict:
    try:
        r = requests.get(url, timeout=8, headers={"User-Agent": "Mozilla/5.0"}, verify=False)
        html = r.text.lower()
        hat_impressum = any(w in html for w in ["impressum", "kontakt", "contact", "about us", "über uns"])
        hat_datenschutz = any(w in html for w in ["datenschutz", "privacy", "dsgvo", "gdpr"])
        return {"impressum": hat_impressum, "datenschutz": hat_datenschutz, "status": r.status_code}
    except Exception as e:
        return {"impressum": False, "datenschutz": False, "status": 0, "fehler": str(e)}


def check_scam_patterns(domain: str, url: str) -> dict:
    domain_lower = domain.lower()
    url_lower = url.lower()

    # Blacklist
    for bl in BLACKLIST_DOMAINS:
        if bl in domain_lower:
            beschreibung = SCAM_BESCHREIBUNGEN.get(bl)
            return {"treffer": True, "grund": "Bekannte Scam-Domain in Blacklist", "beschreibung": beschreibung}

    # Keywords
    for kw in SCAM_KEYWORDS:
        if kw in domain_lower or kw in url_lower:
            beschreibung = SCAM_BESCHREIBUNGEN.get("_crypto_trading_generic")
            return {"treffer": True, "grund": f"Scam-Keyword erkannt: '{kw}'", "beschreibung": beschreibung}

    # Verdächtige TLD
    for tld in SUSPICIOUS_TLDS:
        if domain_lower.endswith(tld):
            return {"treffer": False, "warnung": f"Verdächtige TLD: {tld}"}

    # Viele Zahlen im Domain-Namen
    zahlen = sum(c.isdigit() for c in domain_lower)
    if zahlen >= 3:
        return {"treffer": False, "warnung": "Viele Zahlen im Domain-Namen – oft bei Scam-Seiten"}

    return {"treffer": False}


def berechne_risiko(whois_data, ip_data, impressum_data, scam_data) -> dict:
    score = 0
    punkte = []

    # Scam-Blacklist = sofort ROT
    if scam_data.get("treffer"):
        return {"stufe": "ROT", "score": 100, "punkte": [scam_data.get("grund", "Scam erkannt")]}

    # Domain-Alter
    alter = whois_data.get("alter_tage")
    if alter is None:
        score += 25
        punkte.append("Domain-Alter nicht abrufbar")
    elif alter < 30:
        score += 60
        punkte.append(f"Domain extrem jung: {alter} Tage")
    elif alter < 180:
        score += 35
        punkte.append(f"Domain jung: {alter} Tage")
    elif alter < 365:
        score += 15
        punkte.append(f"Domain unter 1 Jahr: {alter} Tage")

    # Impressum
    if not impressum_data.get("impressum"):
        score += 25
        punkte.append("Kein Impressum/Kontakt gefunden")
    if not impressum_data.get("datenschutz"):
        score += 10
        punkte.append("Keine Datenschutzerklärung gefunden")

    # Scam-Warnung (kein direkter Treffer)
    if scam_data.get("warnung"):
        score += 20
        punkte.append(scam_data["warnung"])

    # Cloudflare
    if ip_data.get("cloudflare"):
        score += 5
        punkte.append("Hinter Cloudflare (verschleierter Server)")

    # Risikostufe
    if score >= 60:
        stufe = "ROT"
    elif score >= 25:
        stufe = "GELB"
    else:
        stufe = "GRUEN"

    return {"stufe": stufe, "score": min(score, 100), "punkte": punkte}


# ─── API Endpoint ────────────────────────────────────────────────────────────

class AnalyseRequest(BaseModel):
    url: str


@app.post("/api/analyse")
async def analyse(req: AnalyseRequest):
    url = clean_url(req.url)
    domain = get_domain(url)

    whois_data = check_whois(domain)
    ip_data = check_ip(domain)
    impressum_data = check_impressum(url)
    scam_data = check_scam_patterns(domain, url)
    risiko = berechne_risiko(whois_data, ip_data, impressum_data, scam_data)

    return {
        "url": url,
        "domain": domain,
        "whois": whois_data,
        "ip": ip_data,
        "impressum": impressum_data,
        "scam": scam_data,
        "risiko": risiko,
        "beschreibung": scam_data.get("beschreibung"),
        "links": {
            "virustotal": f"https://www.virustotal.com/gui/url/{requests.utils.quote(url, safe='')}",
            "bafin": f"https://www.bafin.de/SiteGlobals/Forms/Suche/Warnmeldungensuche_Formular.html?cl2Categories_Produkttypen=Finanzanlage&input_=&resourceId=&submit=Suchen&templateQueryString={domain}",
            "trustpilot": f"https://de.trustpilot.com/review/{domain}",
            "whois_web": f"https://who.is/whois/{domain}",
        }
    }


# ─── Static Files & PWA ──────────────────────────────────────────────────────

app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
async def index():
    return FileResponse("static/index.html")


@app.get("/manifest.json")
async def manifest():
    return FileResponse("static/manifest.json")


@app.get("/sw.js")
async def sw():
    return FileResponse("static/sw.js")

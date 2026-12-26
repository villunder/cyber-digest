#!/usr/bin/env python3
"""
Cyber Security Monitoring & Intelligence Engine (v4.8 - Mobile-Bulletproof Enterprise Edition)
-----------------------------------------------------------------------------------------
- Extindere la 61+ surse RSS/Atom de securitate cu priorități ponderate.
- Securizare XML defensivă (defusedxml + expat DOCTYPE rejection).
- Protecție SSRF robustă (validare URL, blocare IP-uri private, loopback, link-local).
- Cache HTTP inteligent cu ETag/Last-Modified și bypass automat la rulare manuală (workflow_dispatch).
- Parser de date avansat cu suport extins pentru fusuri orare și abrevieri.
- Extracție IOC avansată (CVE-uri și adrese IPv4) și motor de scorare corectat pentru infrastructură.
- Scriere atomică sigură pentru cache și dashboard HTML.
- DOUĂ ieșiri HTML separate și independente:
    1) build_web_dashboard()   -> index.html, servit pe GitHub Pages (CSS Grid/Flexbox/var(), OK pt. browser)
    2) build_mobile_email_html() -> corp de email dedicat, layout single-column stivuit,
       fără CSS Grid/Flexbox/variabile CSS (nesuportate de clienții de mail), fără colspan.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
import datetime
import html
import ipaddress
import json
import os
import re
import smtplib
import ssl
import tempfile
import time
from email.header import Header
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import urllib.error
import urllib.parse
import urllib.request

try:
    import defusedxml.ElementTree as ET
    _XML_HARDENED = True
except ImportError:
    import xml.etree.ElementTree as ET
    import xml.parsers.expat
    _XML_HARDENED = False

    class DoctypeRejectedError(ValueError):
        """Ridicată când un feed XML conține o declarație DOCTYPE."""
        pass

    def _reject_doctype_if_present(content_bytes):
        parser = xml.parsers.expat.ParserCreate()
        def _on_doctype(*args, **kwargs):
            raise DoctypeRejectedError("Feed XML respins: conține DOCTYPE — posibil atac entity expansion.")
        parser.StartDoctypeDeclHandler = _on_doctype
        parser.Parse(content_bytes, True)

    _original_et_fromstring = ET.fromstring
    def _hardened_fromstring(content_bytes):
        _reject_doctype_if_present(content_bytes)
        return _original_et_fromstring(content_bytes)
    ET.fromstring = _hardened_fromstring

from zoneinfo import ZoneInfo

TZ_RO = ZoneInfo("Europe/Bucharest")
ATOM_NS = "{http://www.w3.org/2005/Atom}"

# ==========================================
# CONFIGURARE CELE 61+ SURSE ȘI PRIORITĂȚI
# ==========================================

RSS_SOURCES = [
    # Surse Naționale & Oficiale / Guvernamentale
    {"name": "NCSC UK - News & Threats", "url": "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml", "priority": 90},

    # Threat Intelligence & Știri Securitate Enterprise
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "priority": 75},
    {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "priority": 75},
    {"name": "Krebs on Security", "url": "http://feeds.feedburner.com/krebsonsecurity", "priority": 80},
    {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/", "priority": 70},
    {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml", "priority": 65},
    {"name": "Ars Technica - Security", "url": "https://arstechnica.com/security/feed/", "priority": 70},
    {"name": "SANS ISC StormCast", "url": "https://isc.sans.edu/rssfeed.xml", "priority": 85},
    {"name": "Kaspersky Securelist", "url": "https://securelist.com/feed/", "priority": 80},
    {"name": "Malwarebytes Labs", "url": "https://www.malwarebytes.com/blog/feed/index.xml", "priority": 75},
    {"name": "Schneier on Security", "url": "https://www.schneier.com/feed/atom/", "priority": 75},
    {"name": "The Register - Security", "url": "https://www.theregister.com/security/headlines.atom", "priority": 70},
    {"name": "CSO Online", "url": "https://www.csoonline.com/feed/", "priority": 65},
    {"name": "Help Net Security", "url": "https://www.helpnetsecurity.com/feed/", "priority": 70},
    {"name": "HackRead", "url": "https://www.hackread.com/feed/", "priority": 65},

    # Windows și Ecosistemul Microsoft
    {"name": "Microsoft Security Response (MSRC)", "url": "https://api.msrc.microsoft.com/update-guide/rss", "priority": 95},
    {"name": "Microsoft Security Blog", "url": "https://www.microsoft.com/en-us/security/blog/feed/", "priority": 85},

    # Threat Intel Vendori & Infra
    {"name": "Cisco Talos Intelligence", "url": "https://blog.talosintelligence.com/rss/", "priority": 85},
    {"name": "Unit 42 (Palo Alto Networks)", "url": "https://unit42.paloaltonetworks.com/feed/", "priority": 85},
    {"name": "CrowdStrike Blog", "url": "https://www.crowdstrike.com/blog/feed/", "priority": 85},
    {"name": "Check Point Research", "url": "https://research.checkpoint.com/feed/", "priority": 80},
    {"name": "ESET WeLiveSecurity", "url": "https://www.welivesecurity.com/feed/", "priority": 75},
    {"name": "Rapid7 Blog", "url": "https://blog.rapid7.com/rss/", "priority": 80},
    {"name": "Red Canary Blog", "url": "https://redcanary.com/feed/", "priority": 80},
    {"name": "Censys Research", "url": "https://censys.com/feed/", "priority": 75},

    # Android și Securitate Mobilă
    {"name": "Google - Safety & Security", "url": "https://blog.google/technology/safety-security/rss/", "priority": 85},  # feed-ul vechi security.googleblog.com e mort din 2026
    {"name": "Android Police - News", "url": "https://www.androidpolice.com/feed/", "priority": 60},
    {"name": "Android Authority", "url": "https://www.androidauthority.com/feed/", "priority": 60},

    # Hardware Hacks și Securitate Low-Level / Embedded
    {"name": "Hackaday", "url": "https://hackaday.com/feed/", "priority": 65},
    {"name": "Tom's Hardware", "url": "https://www.tomshardware.com/feeds/all", "priority": 60},
    {"name": "IEEE Spectrum", "url": "https://spectrum.ieee.org/rss/fulltext", "priority": 65},
    {"name": "Phoronix", "url": "https://www.phoronix.com/rss.php", "priority": 60},

    # Platforme Web, Cloud & Tehnologii Direct Vizate
    {"name": "Joomla Community News", "url": "https://community.joomla.org/blogs.feed?type=rss", "priority": 90},
    {"name": "Joomla Security Announcements", "url": "https://developer.joomla.org/security-centre.feed?type=rss", "priority": 95},
    {"name": "PHP.net News", "url": "https://www.php.net/news.rss", "priority": 90},
    {"name": "Cloudflare Blog - Security", "url": "https://blog.cloudflare.com/tag/security/rss/", "priority": 85},
    {"name": "GitHub Security Advisories", "url": "https://github.blog/category/security/feed/", "priority": 85},
    {"name": "Project Zero (Google)", "url": "https://googleprojectzero.blogspot.com/feeds/posts/default", "priority": 95},
    {"name": "PortSwigger Web Security", "url": "https://portswigger.net/research/rss", "priority": 90},
    {"name": "Wordfence Security Blog", "url": "https://www.wordfence.com/feed/", "priority": 85},

    # --- Adăugate/verificate de pe runner-ul GitHub (probe 8 oct. 2026) ---
    {"name": "DNSC - Știri și alerte", "url": "https://www.dnsc.ro/feed", "priority": 95},
    {"name": "CISA - Known Exploited Vulnerabilities", "type": "cisa_kev", "priority": 100,
     "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
     "urls": ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
              "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"]},
    {"name": "NVD NIST - Critical CVEs", "type": "nvd_api", "push": False, "priority": 90,
     "url": "https://services.nvd.nist.gov/rest/json/cves/2.0"},
    {"name": "CERT-EU - Security Advisories", "url": "https://cert.europa.eu/publications/security-advisories-rss", "priority": 90},
    {"name": "CERT-EU - Threat Intelligence", "url": "https://cert.europa.eu/publications/threat-intelligence-rss", "priority": 85},
    {"name": "CERT/CC - Vulnerability Notes", "url": "https://kb.cert.org/vuls/atomfeed/", "priority": 90},
    {"name": "AWS Security Bulletins", "url": "https://aws.amazon.com/security/security-bulletins/feed/", "priority": 90},
    {"name": "AWS Security Blog", "url": "https://aws.amazon.com/blogs/security/feed/", "priority": 80},
    {"name": "Google Cloud Threat Intelligence", "url": "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", "priority": 85},
    {"name": "SentinelOne Labs", "url": "https://www.sentinelone.com/labs/feed/", "priority": 80},
    {"name": "Zero Day Initiative", "url": "https://www.zerodayinitiative.com/rss/published/", "priority": 85},
    {"name": "Elastic Security Labs", "url": "https://www.elastic.co/security-labs/rss/feed.xml", "priority": 85},
    {"name": "watchTowr Labs", "url": "https://labs.watchtowr.com/rss/", "priority": 85},
    {"name": "Huntress Blog", "url": "https://www.huntress.com/blog/rss.xml", "priority": 80},
    {"name": "Citizen Lab", "url": "https://citizenlab.ca/feed/", "priority": 75},
    {"name": "The Record (Recorded Future News)", "url": "https://therecord.media/feed", "priority": 75},
    {"name": "Health-ISAC", "url": "https://health-isac.org/feed/", "priority": 85},
    {"name": "Chrome Releases", "url": "https://chromereleases.googleblog.com/feeds/posts/default", "priority": 75},
    {"name": "PHP.net - Releases", "url": "https://www.php.net/releases/feed.php", "priority": 90},
]

SOURCE_PRIORITY_MAP = {src['name']: src['priority'] for src in RSS_SOURCES}

KEYWORDS_TARGETED = [
    "joomla", "php", "cpanel", "apache", ".htaccess", "mysql", "mariadb",
    "exim", "roundcube", "bind9", "isc bind", "named.conf", "mod_security", "whm"
]

KEYWORDS_CRITICAL = [
    "rce", "remote code execution", "zero-day", "0-day", "unauthenticated",
    "critical", "sql injection", "sqli", "privilege escalation", "ransomware",
    "active exploitation", "exploited in the wild", "cvss 9", "cvss 10"
]

KEYWORDS_GENERAL = [
    "cve-", "vulnerability", "patch", "bypass", "malware", "phishing",
    "xss", "cross-site scripting", "denial of service", "dos", "ddos",
    "windows", "patch tuesday", "android", "pixel", "firmware",
    "hardware", "microcode", "side-channel", "spectre", "meltdown", "uefi", "bios"
]

HOURS_LOOKBACK = 36
# Surse rare dar importante: fereastra de 36h le golește aproape mereu (ex. Joomla, PHP.net).
LONG_WINDOW_HOURS = 168
LONG_WINDOW_SOURCES = {
    "Joomla Security Announcements", "Joomla Community News", "PHP.net News", "PHP.net - Releases",
    "Wordfence Security Blog", "Project Zero (Google)", "Google - Safety & Security",
    "PortSwigger Web Security", "NCSC UK - News & Threats", "GitHub Security Advisories",
    "Kaspersky Securelist", "DNSC - Știri și alerte", "CISA - Known Exploited Vulnerabilities",
    "CERT-EU - Security Advisories", "CERT/CC - Vulnerability Notes", "AWS Security Bulletins",
    "Zero Day Initiative", "Health-ISAC",
}
# Surse de consum/hardware: păstrăm doar articolele cu semnal real de securitate.
NOISY_SOURCES = {
    "Android Authority", "Android Police - News", "Tom's Hardware", "Phoronix",
    "Hackaday", "IEEE Spectrum",
}
KEYWORDS_STRICT_SECURITY = [
    "cve-", "vulnerability", "vulnerabilities", "exploit", "exploited", "malware", "ransomware",
    "phishing", "zero-day", "0-day", "security update", "security patch", "backdoor", "botnet",
    "side-channel", "spectre", "meltdown", "microcode",
]

def lookback_for(source_name):
    return LONG_WINDOW_HOURS if source_name in LONG_WINDOW_SOURCES else HOURS_LOOKBACK

# Notificări push (ntfy): active doar dacă NTFY_TOPIC este setat.
NTFY_MIN_SCORE = int(os.getenv("NTFY_MIN_SCORE", "80"))
NTFY_MAX_PER_RUN = 5
SOURCES_LABEL = f"{len(RSS_SOURCES)} surse configurate"
MAX_THREADS = min(32, max(8, len(RSS_SOURCES)))
REQUEST_TIMEOUT = 10

TZ_ABBR_OFFSETS = {
    'UT': '+0000', 'GMT': '+0000', 'UTC': '+0000', 'Z': '+0000',
    'EST': '-0500', 'EDT': '-0400',
    'CST': '-0600', 'CDT': '-0500',
    'MST': '-0700', 'MDT': '-0600',
    'PST': '-0800', 'PDT': '-0700',
    'BST': '+0100', 'CEST': '+0200', 'CET': '+0100'
}

# ==========================================
# HELPERI: URL, XML, DATE & IOC
# ==========================================

def first_not_none(*nodes):
    for n in nodes:
        if n is not None:
            return n
    return None

def is_safe_url(url):
    if not url or url == "#":
        return False
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            return False
        host = (parsed.hostname or "").lower()
        if host == "localhost" or host.endswith(".local"):
            return False
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
        except ValueError:
            pass
        return True
    except ValueError:
        return False

def normalize_url(url):
    if not is_safe_url(url):
        return "#"
    try:
        parsed = urllib.parse.urlparse(url)
        query_params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        filtered_params = [
            (k, v) for k, v in query_params
            if not k.lower().startswith(('utm_', 'fbclid', 'gclid', 'ref', 'source'))
        ]
        normalized_query = urllib.parse.urlencode(filtered_params)
        return urllib.parse.urlunparse((
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path,
            parsed.params,
            normalized_query,
            ''
        ))
    except Exception:
        return url

def parse_pub_date(date_str):
    if not date_str:
        return None
    clean_str = re.sub(r'\s+', ' ', date_str).strip()
    for abbr, offset in TZ_ABBR_OFFSETS.items():
        if clean_str.endswith(f' {abbr}'):
            clean_str = clean_str[:-len(abbr)] + offset
            break

    formats = [
        "%a, %d %b %Y %H:%M:%S %z",
        "%a, %d %b %Y %H:%M:%S.%f %z",
        "%a, %d %b %Y %H:%M:%S GMT",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%SZ",
        "%a, %d %b %Y %H:%M:%S",
        "%b %d, %Y %H:%M:%S%z",      # CrowdStrike: "Oct 08, 2026 00:00:00-0500"
        "%d %b %Y %H:%M:%S %z",
        "%d %b %Y %H:%M:%S",         # fără zi a săptămânii/fus: se presupune UTC
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
    ]
    for fmt in formats:
        try:
            dt = datetime.datetime.strptime(clean_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return dt
        except ValueError:
            continue
    return None

def contains_keyword(text, keywords):
    for k in keywords:
        if k and not k[0].isalnum():
            pattern = re.escape(k)
        else:
            pattern = r"\b" + re.escape(k) + r"\b"
        if re.search(pattern, text, re.IGNORECASE):
            return True
    return False

def extract_iocs(text):
    cves = sorted(list(set(re.findall(r'CVE-\d{4}-\d{4,7}', text, re.IGNORECASE))))
    ips = sorted(list(set(re.findall(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b', text))))
    return {'cves': cves, 'ips': ips}

HTTP_RETRY_ATTEMPTS = 3
HTTP_RETRY_BACKOFF_BASE = 1.5

MAX_FEED_BYTES = 20_000_000


def _maybe_gunzip(body, content_encoding=None):
    """Unele CDN-uri trimit gzip fără Accept-Encoding; decomprimăm cu limită de mărime (anti zip-bomb)."""
    if body[:2] == b"\x1f\x8b" or "gzip" in (content_encoding or "").lower():
        import zlib
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = dec.decompress(body, MAX_FEED_BYTES)
        if dec.unconsumed_tail:
            raise ValueError("feed prea mare după decomprimare")
        return out
    return body


def _fetch_url_with_retry(url, headers, timeout):
    last_error = None
    for attempt in range(HTTP_RETRY_ATTEMPTS):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as response:
                body = _maybe_gunzip(response.read(MAX_FEED_BYTES), response.headers.get('Content-Encoding'))
                return body, response.headers.get('ETag'), response.headers.get('Last-Modified'), 200
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return b"", None, None, 304
            last_error = e
            if 400 <= e.code < 500 and e.code not in (408, 429):
                break  # 403/404/410 sunt permanente: retry doar consumă timp
            if attempt < HTTP_RETRY_ATTEMPTS - 1:
                time.sleep(HTTP_RETRY_BACKOFF_BASE * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last_error = e
            if attempt < HTTP_RETRY_ATTEMPTS - 1:
                time.sleep(HTTP_RETRY_BACKOFF_BASE * (attempt + 1))
    raise last_error

FEED_HEALTH = {}

def _serialize_articles(articles):
    out = []
    for art in articles:
        c = art.copy()
        if isinstance(c.get('date'), datetime.datetime):
            c['date'] = c['date'].isoformat()
        c.pop('date_obj', None)
        out.append(c)
    return out

def _make_article(source, title, link, description, pub_dt):
    clean_desc = html.unescape(description or "")[:300]
    clean_desc = clean_desc + "..." if description else ""
    return {
        'source': source['name'],
        'title': title,
        'link': normalize_url(link),
        'description': clean_desc,
        'date': pub_dt.isoformat(),
        'date_obj': pub_dt,
        'date_unknown': False,
        'iocs': extract_iocs(f"{title} {clean_desc}"),
        'no_push': source.get('push') is False,
    }

def parse_cisa_kev(data, source, now_utc):
    threshold = now_utc - datetime.timedelta(hours=lookback_for(source['name']))
    articles = []
    for v in data.get('vulnerabilities', []):
        try:
            added = datetime.datetime.strptime(v['dateAdded'], '%Y-%m-%d').replace(tzinfo=datetime.timezone.utc)
        except (KeyError, ValueError):
            continue
        if added < threshold:
            continue
        cve = v.get('cveID', '')
        ransom = " Folosit în campanii ransomware." if v.get('knownRansomwareCampaignUse') == 'Known' else ""
        title = f"CISA KEV: {cve} — {v.get('vendorProject', '')} {v.get('product', '')}: {v.get('vulnerabilityName', '')}".strip()
        desc = (f"Exploited in the wild (CISA Known Exploited Vulnerabilities, adăugat {v['dateAdded']}).{ransom} "
                f"{v.get('shortDescription', '')}")
        articles.append(_make_article(source, title, f"https://nvd.nist.gov/vuln/detail/{cve}", desc, added))
    return articles

def parse_nvd(data, source, now_utc):
    articles = []
    for item in data.get('vulnerabilities', []):
        cve = item.get('cve', {})
        cid = cve.get('id')
        if not cid:
            continue
        try:
            pub = datetime.datetime.fromisoformat(cve['published'])
        except (KeyError, ValueError):
            continue
        if pub.tzinfo is None:
            pub = pub.replace(tzinfo=datetime.timezone.utc)
        desc = next((d.get('value', '') for d in cve.get('descriptions', []) if d.get('lang') == 'en'), "")
        score = None
        for key in ('cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30'):
            metrics = cve.get('metrics', {}).get(key)
            if metrics:
                score = metrics[0].get('cvssData', {}).get('baseScore')
                break
        score_txt = f" (CVSS {score})" if score is not None else ""
        title = f"NVD critical vulnerability: {cid}{score_txt} {desc[:110]}".strip()
        articles.append(_make_article(source, title, f"https://nvd.nist.gov/vuln/detail/{cid}", desc, pub))
    return articles

def _nvd_request_url(source, now_utc):
    start = now_utc - datetime.timedelta(hours=HOURS_LOOKBACK)
    fmt = lambda d: urllib.parse.quote(d.strftime('%Y-%m-%dT%H:%M:%S.000') + '+00:00')
    return (f"{source['url']}?cvssV3Severity=CRITICAL&resultsPerPage=100"
            f"&pubStartDate={fmt(start)}&pubEndDate={fmt(now_utc)}")

def fetch_json_source(source, http_cache):
    """Surse JSON (CISA KEV, NVD API). La eroare se folosesc articolele din cache (stale)."""
    cache_key = f"json::{source['name']}"
    cache_entry = http_cache.get(cache_key, {})
    headers = {'User-Agent': 'CyberSecurityMonitor/4.8', 'Accept': 'application/json'}
    if source['type'] == 'nvd_api' and os.getenv("NVD_API_KEY"):
        headers['apiKey'] = os.getenv("NVD_API_KEY")
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    try:
        urls = source.get('urls') or [source['url']]
        last_err = None
        data = None
        for base in urls:
            try:
                url = _nvd_request_url(source, now_utc) if source['type'] == 'nvd_api' else base
                content, _, _, _ = _fetch_url_with_retry(url, headers, REQUEST_TIMEOUT * 2)
                data = json.loads(content)
                break
            except Exception as e:
                last_err = e
        if data is None:
            raise last_err
        parser = parse_cisa_kev if source['type'] == 'cisa_kev' else parse_nvd
        articles = parser(data, source, now_utc)
        http_cache[cache_key] = {'etag': None, 'last_modified': None, 'cached_articles': _serialize_articles(articles)}
        FEED_HEALTH[source['name']] = {'ok': True, 'status': f"JSON {len(articles)}"}
        return articles
    except Exception as e:
        print(f"[!] Eroare la sursa JSON '{source['name']}': {type(e).__name__}: {str(e)[:100]}")
        stale = _restore_cached_articles(cache_entry)
        FEED_HEALTH[source['name']] = {'ok': False, 'status': f"{type(e).__name__}: {str(e)[:80]}", 'stale': len(stale)}
        return stale

def _restore_cached_articles(cache_entry):
    cached_arts = copy.deepcopy(cache_entry.get('cached_articles', []))
    for art in cached_arts:
        date_val = art.get('date')
        if isinstance(date_val, str):
            try:
                art['date'] = datetime.datetime.fromisoformat(date_val)
            except ValueError:
                pass
        art['date_obj'] = art.get('date')
    return cached_arts

def _entry_link(item):
    """RSS: <link>text</link>. Atom: mai multe <link>; alegem rel="alternate" (sau fără rel), nu „replies”/„edit”/„self”
    (Blogger pune primul link spre feed-ul de comentarii, ceea ce ducea cititorul la un XML în loc de articol)."""
    link = item.find('link')
    if link is not None and link.text and link.text.strip():
        return link.text.strip()
    fallback = None
    for ln in item.findall(f'{ATOM_NS}link'):
        href = ln.attrib.get('href')
        if not href:
            continue
        if ln.attrib.get('rel', 'alternate') == 'alternate':
            return href
        fallback = fallback or href
    if link is not None and link.attrib.get('href'):
        return link.attrib['href']
    return fallback or '#'


def fetch_single_feed(source, http_cache):
    if source.get('type') in ('cisa_kev', 'nvd_api'):
        return fetch_json_source(source, http_cache)
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 CyberSecurityMonitor/4.8'
    }

    cache_entry = http_cache.get(source['url'], {})
    if cache_entry.get('etag'):
        headers['If-None-Match'] = cache_entry['etag']
    if cache_entry.get('last_modified'):
        headers['If-Modified-Since'] = cache_entry['last_modified']

    try:
        content, new_etag, new_last_modified, status_code = _fetch_url_with_retry(source['url'], headers, REQUEST_TIMEOUT)
        if status_code == 304:
            FEED_HEALTH[source['name']] = {'ok': True, 'status': '304'}
            return _restore_cached_articles(cache_entry)
    except Exception as e:
        print(f"[!] Eroare la sursa '{source['name']}': {type(e).__name__}: {e}")
        stale = _restore_cached_articles(cache_entry)  # nu pierdem articolele deja cunoscute la o eroare tranzitorie
        FEED_HEALTH[source['name']] = {'ok': False, 'status': f"{type(e).__name__}: {str(e)[:80]}", 'stale': len(stale)}
        return stale

    articles = []
    try:
        root = ET.fromstring(content)
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        threshold_time = now_utc - datetime.timedelta(hours=lookback_for(source['name']))

        items = root.findall('.//item') or root.findall(f'.//{ATOM_NS}entry')
        for item in items:
            title_node = first_not_none(item.find('title'), item.find(f'{ATOM_NS}title'))
            desc_node = first_not_none(item.find('description'), item.find(f'{ATOM_NS}summary'), item.find(f'{ATOM_NS}content'))
            date_node = first_not_none(item.find('pubDate'), item.find(f'{ATOM_NS}published'), item.find(f'{ATOM_NS}updated'))

            title = title_node.text.strip() if title_node is not None and title_node.text else "Fără titlu"
            link = normalize_url(_entry_link(item))

            description = desc_node.text if desc_node is not None and desc_node.text else ""
            clean_desc = html.unescape(re.sub(r'<[^<]+?>', '', description))[:300] + "..." if description else ""

            pub_date_str = date_node.text if date_node is not None else None
            pub_dt = parse_pub_date(pub_date_str) if pub_date_str else None

            date_unknown = pub_dt is None
            if not date_unknown and pub_dt < threshold_time:
                continue

            iocs = extract_iocs(f"{title} {clean_desc}")

            articles.append({
                'source': source['name'],
                'title': title,
                'link': link,
                'description': clean_desc,
                'date': pub_dt.isoformat() if pub_dt else now_utc.isoformat(),
                'date_obj': pub_dt or now_utc,
                'date_unknown': date_unknown,
                'iocs': iocs
            })

        serializable_articles = []
        for art in articles:
            art_copy = art.copy()
            if isinstance(art_copy.get('date'), datetime.datetime):
                art_copy['date'] = art_copy['date'].isoformat()
            if 'date_obj' in art_copy:
                del art_copy['date_obj']
            serializable_articles.append(art_copy)

        http_cache[source['url']] = {
            'etag': new_etag,
            'last_modified': new_last_modified,
            'cached_articles': serializable_articles
        }
        FEED_HEALTH[source['name']] = {'ok': True, 'status': '200'}
    except Exception as e:
        print(f"[!] Eroare parsare XML pentru '{source['name']}': {e}")
        stale = _restore_cached_articles(cache_entry)
        FEED_HEALTH[source['name']] = {'ok': False, 'status': f"Parse: {str(e)[:80]}", 'stale': len(stale)}
        return stale

    return articles

# ==========================================
# PERSISTENȚĂ CACHE ATOMIC
# ==========================================

CACHE_FILENAME = "security_engine_cache.json"

def load_cache():
    if not os.path.exists(CACHE_FILENAME):
        return {}
    try:
        with open(CACHE_FILENAME, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def save_cache(cache_data):
    dir_name = os.path.dirname(os.path.abspath(CACHE_FILENAME)) or "."
    fd, tmp_path = tempfile.mkstemp(dir=dir_name, text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(cache_data, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, CACHE_FILENAME)
    except Exception as e:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        print(f"[!] Eroare salvare atomică cache: {e}")

LAST_CACHE = {}

def _age_hours(iso, now_utc):
    try:
        return (now_utc - datetime.datetime.fromisoformat(iso)).total_seconds() / 3600
    except (ValueError, TypeError):
        return 0

def fetch_and_filter():
    cache = load_cache()

    global LAST_CACHE, SOURCES_LABEL
    LAST_CACHE = cache
    force_refresh = os.getenv("FORCE_REFRESH", "").lower() == "true"

    if force_refresh:
        print("[*] FORCE_REFRESH activ: se resetează cache-ul HTTP pentru date proaspete.")
        http_cache = {}
    else:
        http_cache = cache.get('http_cache', {})

    all_articles = []
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        future_to_src = {executor.submit(fetch_single_feed, src, http_cache): src for src in RSS_SOURCES}
        for future in as_completed(future_to_src):
            try:
                res = future.result()
                for art in res:
                    if isinstance(art.get('date'), str):
                        try:
                            art['date'] = datetime.datetime.fromisoformat(art['date'])
                        except ValueError as ve:
                            print(f"[!] Eroare parsare dată ISO pentru articolul '{art.get('title', 'Necunoscut')}': {ve}")
                    if 'date_obj' not in art:
                        art['date_obj'] = art.get('date')
                all_articles.extend(res)
            except Exception as e:
                print(f"[!] Eroare thread feed: {e}")

    seen_links = set()
    deduped = []
    for art in all_articles:
        key = art['link'] if art['link'] != '#' else (art['source'], art['title'])
        if key in seen_links:
            continue
        seen_links.add(key)
        deduped.append(art)

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    first_seen_cache = cache.get('first_seen', {})
    bounded_deduped = []

    for art in deduped:
        cache_key = art['link'] if art['link'] != '#' else f"{art['source']}::{art['title']}"
        if art['date_unknown']:
            first_seen_iso = first_seen_cache.get(cache_key)
            if not first_seen_iso:
                first_seen_cache[cache_key] = now_utc.isoformat()
                bounded_deduped.append(art)
            else:
                try:
                    fs = datetime.datetime.fromisoformat(first_seen_iso)
                    if (now_utc - fs).total_seconds() / 3600 <= lookback_for(art['source']):
                        bounded_deduped.append(art)
                except ValueError:
                    bounded_deduped.append(art)
        else:
            if isinstance(art.get('date'), datetime.datetime) and (now_utc - art['date']).total_seconds() / 3600 <= lookback_for(art['source']):
                bounded_deduped.append(art)

    # Prune first_seen (crește nelimitat altfel) și înregistrează sănătatea surselor
    first_seen_cache = {k: v for k, v in first_seen_cache.items()
                        if _age_hours(v, now_utc) <= LONG_WINDOW_HOURS}
    ok_count = sum(1 for src in RSS_SOURCES if FEED_HEALTH.get(src['name'], {}).get('ok'))
    failed = {n: h['status'] for n, h in FEED_HEALTH.items() if not h.get('ok')}
    SOURCES_LABEL = f"{ok_count}/{len(RSS_SOURCES)} surse active"
    print(f"[*] Surse active: {ok_count}/{len(RSS_SOURCES)}; eșuate: {len(failed)}")
    for n, st in sorted(failed.items()):
        print(f"    - {n}: {st}")
    # Elimină intrările HTTP ale surselor scoase din configurare (cache-ul nu mai crește cu surse moarte)
    valid_keys = {src['url'] for src in RSS_SOURCES} | {f"json::{src['name']}" for src in RSS_SOURCES if src.get('type')}
    http_cache = {k: v for k, v in http_cache.items() if k in valid_keys}
    cache['first_seen'] = first_seen_cache
    cache['http_cache'] = http_cache
    cache['feed_health'] = {'updated': now_utc.isoformat(), 'ok': ok_count,
                            'total': len(RSS_SOURCES), 'failed': failed}
    save_cache(cache)

    categorized = {'targeted': [], 'critical': [], 'general': []}

    for art in bounded_deduped:
        text_to_scan = f"{art['title']} {art['description']}".lower()
        if isinstance(art.get('date'), datetime.datetime):
            art['is_new'] = (now_utc - art['date']).total_seconds() <= 21600
        else:
            art['is_new'] = False

        is_targeted_infra = contains_keyword(text_to_scan, KEYWORDS_TARGETED)
        has_critical = contains_keyword(text_to_scan, KEYWORDS_CRITICAL)
        has_general = contains_keyword(text_to_scan, KEYWORDS_GENERAL)

        if art['source'] in NOISY_SOURCES and not (
                is_targeted_infra or has_critical or art['iocs']['cves']
                or contains_keyword(text_to_scan, KEYWORDS_STRICT_SECURITY)):
            continue

        score = 0
        if is_targeted_infra:
            score += 30
        if has_general:
            score += 10
        if has_critical:
            score += 70

        cvss_match = re.search(r'(?:cvss(?:\s*v?3\.[01])?|base\s+score)[:\s_v]*([0-9.]+)', text_to_scan, re.IGNORECASE)
        if cvss_match:
            try:
                cvss_val = float(cvss_match.group(1))
                if 0.0 <= cvss_val <= 10.0:
                    score += int(cvss_val * 3)
            except ValueError:
                pass

        if "exploited in the wild" in text_to_scan or "active exploitation" in text_to_scan:
            score += 30

        art['risk_score'] = score
        art['is_targeted_infra'] = is_targeted_infra

        if is_targeted_infra:
            categorized['targeted'].append(art)
        elif score >= 70:
            categorized['critical'].append(art)
        else:
            categorized['general'].append(art)

    for cat in categorized:
        categorized[cat].sort(key=lambda x: (
            x['risk_score'],
            SOURCE_PRIORITY_MAP.get(x['source'], 50),
            x.get('date', '')
        ), reverse=True)

    return categorized

# ==========================================
# 1) GENERATOR DASHBOARD WEB (GitHub Pages)
# ==========================================

RE_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

def format_cve(text):
    """Evidențiază CVE-urile din titlu. Fără link: titlul e deja un link, iar <a> în <a> este HTML invalid
    (browserul închide linkul titlului la CVE). Linkurile spre NVD sunt pe pastilele CVE ale cardului."""
    if not text:
        return ""
    escaped_text = html.escape(text)
    return RE_CVE.sub(
        lambda m: f'<span class="cve-badge">{m.group(0)}</span>',
        escaped_text
    )

def generate_cards_html(articles, category_class):
    if not articles:
        return '<p class="no-data">Nicio alertă detectată în intervalul specificat.</p>'

    cards = []
    for art in articles:
        new_badge = '<span class="badge badge-new">NOU</span>' if art['is_new'] else ''
        infra_badge = '<span class="badge badge-infra">INFRA</span>' if art.get('is_targeted_infra') and category_class != 'targeted-card' else ''
        score_badge = f'<span class="badge badge-score">SCORE: {art.get("risk_score", 0)}</span>'

        ioc_html = ""
        if art['iocs']['cves'] or art['iocs']['ips']:
            # CVE-urile din titlu întâi: ele trebuie să aibă mereu link spre NVD
            cves = sorted(art['iocs']['cves'], key=lambda c: c.upper() not in art['title'].upper())
            cve_spans = "".join([
                f'<a class="ioc-pill" href="https://nvd.nist.gov/vuln/detail/{c.upper()}" target="_blank" rel="noopener">CVE: {c}</a>'
                for c in cves[:3]])
            ip_spans = "".join([f'<span class="ioc-pill">IP: {ip}</span>' for ip in art['iocs']['ips'][:2]])
            ioc_html = f'<div class="ioc-container">{cve_spans}{ip_spans}</div>'

        title_formatted = format_cve(art['title'])
        desc_formatted = html.escape(art['description'])

        art_date = art.get('date')
        if isinstance(art_date, datetime.datetime):
            date_str = art_date.astimezone(TZ_RO).strftime('%d %b %Y, %H:%M')
        else:
            date_str = str(art_date)

        card = f"""
        <div class="card {category_class}">
            <div class="card-header">
                <span class="source-tag">{html.escape(art['source'])}</span>
                <span class="date-tag">{date_str}</span>
                {score_badge}
                {new_badge}
                {infra_badge}
            </div>
            <h3 class="card-title"><a href="{html.escape(art['link'])}" target="_blank" rel="noopener">{title_formatted}</a></h3>
            <p class="card-desc">{desc_formatted}</p>
            {ioc_html}
        </div>
        """
        cards.append(card)
    return "\n".join(cards)

def build_web_dashboard(categorized):
    now_ro_str = datetime.datetime.now(TZ_RO).strftime('%d %b %Y, %H:%M (Ora RO)')
    total_targeted = len(categorized['targeted'])
    total_critical = len(categorized['critical'])
    total_general = len(categorized['general'])
    total_all = total_targeted + total_critical + total_general

    html_content = f"""<!DOCTYPE html>
<html lang="ro">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Cyber Digest</title>
    <meta name="color-scheme" content="dark light">
    <meta name="theme-color" content="#07080d" media="(prefers-color-scheme: dark)">
    <meta name="theme-color" content="#f6f7fb" media="(prefers-color-scheme: light)">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <style>
        :root {{
            color-scheme: dark light;
            --bg: #07080d;
            --bg-glow-1: rgba(99, 102, 241, 0.28);
            --bg-glow-2: rgba(34, 211, 238, 0.18);
            --surface: rgba(255, 255, 255, 0.05);
            --surface-hover: rgba(255, 255, 255, 0.085);
            --border: rgba(255, 255, 255, 0.10);
            --text: #f5f7ff;
            --muted: #aab1cc;
            --targeted: #ffb454;
            --critical: #ff7a8a;
            --general: #5ad1ff;
            --ok: #3ddc97;
            --accent: #818cf8;
            --accent-solid: #4f46e5;
            --on-accent: #ffffff;
            --pill-new-bg: #3ddc97; --pill-new-fg: #04281a;
            --pill-infra-bg: #c4b5fd; --pill-infra-fg: #1e1b4b;
            --ioc: #ff9aa6;
            --shadow: 0 10px 40px rgba(0, 0, 0, 0.35);
        }}
        @media (prefers-color-scheme: light) {{
            :root {{
                --bg: #f5f6fb;
                --bg-glow-1: rgba(99, 102, 241, 0.16);
                --bg-glow-2: rgba(34, 211, 238, 0.14);
                --surface: #ffffff;
                --surface-hover: #ffffff;
                --border: rgba(15, 23, 42, 0.10);
                --text: #0b1020;
                --muted: #4a5270;
                --targeted: #b45309;
                --critical: #c81e3a;
                --general: #0369a1;
                --ok: #047857;
                --accent: #4338ca;
                --accent-solid: #4338ca;
                --pill-new-bg: #c7f5df; --pill-new-fg: #054d33;
                --pill-infra-bg: #e0d9ff; --pill-infra-fg: #3b1d8f;
                --ioc: #b4233a;
                --shadow: 0 10px 30px rgba(30, 41, 90, 0.10);
            }}
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        html {{ -webkit-text-size-adjust: 100%; font-size: clamp(17px, 0.35vw + 15.5px, 20px); background: var(--bg); scroll-behavior: smooth; }}
        body {{
            font-family: "Inter", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
            background: var(--bg); color: var(--text); line-height: 1.6;
            min-height: 100vh; overflow-x: hidden; overflow-wrap: anywhere;
            padding: clamp(16px, 4vw, 48px);
            padding-left: max(clamp(16px, 4vw, 48px), env(safe-area-inset-left));
            padding-right: max(clamp(16px, 4vw, 48px), env(safe-area-inset-right));
            -webkit-font-smoothing: antialiased; font-feature-settings: "cv11", "ss01";
        }}
        body::before {{
            content: ""; position: fixed; inset: -20vmax; z-index: 0; pointer-events: none;
            background:
                radial-gradient(40vmax 40vmax at 15% 8%, var(--bg-glow-1), transparent 60%),
                radial-gradient(36vmax 36vmax at 88% 18%, var(--bg-glow-2), transparent 60%);
            animation: drift 28s ease-in-out infinite alternate;
        }}
        @keyframes drift {{ from {{ transform: translate3d(0,0,0) scale(1); }} to {{ transform: translate3d(2vmax, 3vmax, 0) scale(1.08); }} }}
        @keyframes rise {{ from {{ opacity: 0; transform: translateY(16px); }} to {{ opacity: 1; transform: none; }} }}
        @keyframes pulse-dot {{ 0%,100% {{ box-shadow: 0 0 0 0 color-mix(in srgb, var(--ok) 60%, transparent); }} 70% {{ box-shadow: 0 0 0 10px transparent; }} }}
        a:focus-visible, button:focus-visible, input:focus-visible {{ outline: 3px solid var(--accent); outline-offset: 3px; border-radius: 12px; }}

        .container {{ position: relative; z-index: 1; max-width: 1400px; margin: 0 auto; }}

        header {{ margin-bottom: clamp(24px, 4vw, 44px); }}
        .status {{ display: inline-flex; align-items: center; gap: 10px; font-size: 0.85rem; font-weight: 600; color: var(--muted); padding: 8px 14px; border: 1px solid var(--border); border-radius: 999px; background: var(--surface); }}
        .status i {{ width: 10px; height: 10px; border-radius: 50%; background: var(--ok); animation: pulse-dot 2.4s infinite; flex: none; }}
        h1 {{ font-size: clamp(2.6rem, 9vw, 5.2rem); line-height: 1; font-weight: 800; letter-spacing: -0.04em; margin: 18px 0 12px;
              background: linear-gradient(100deg, var(--text) 0%, var(--accent) 55%, var(--general) 100%); -webkit-background-clip: text; background-clip: text; color: transparent; padding-bottom: 0.08em; }}
        .last-update {{ font-size: clamp(1rem, 1.6vw, 1.2rem); color: var(--muted); font-weight: 500; }}

        .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: clamp(10px, 1.6vw, 20px); margin-bottom: clamp(20px, 3vw, 32px); }}
        .stat-card {{ position: relative; padding: clamp(16px, 2.4vw, 26px); border-radius: 24px; background: var(--surface); border: 1px solid var(--border); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); box-shadow: var(--shadow); overflow: hidden; transition: transform .25s ease, background .25s ease; }}
        .stat-card::after {{ content: ""; position: absolute; left: 0; right: 0; top: 0; height: 4px; background: var(--border); }}
        .stat-card.targeted::after {{ background: var(--targeted); }}
        .stat-card.critical::after {{ background: var(--critical); }}
        .stat-card.general::after {{ background: var(--general); }}
        .stat-label {{ font-size: clamp(0.78rem, 1.2vw, 0.92rem); font-weight: 600; color: var(--muted); letter-spacing: 0.02em; line-height: 1.3; }}
        .stat-value {{ font-size: clamp(2.4rem, 6vw, 4rem); font-weight: 800; line-height: 1.05; letter-spacing: -0.03em; margin-top: 6px; font-variant-numeric: tabular-nums; }}
        .stat-card.targeted .stat-value {{ color: var(--targeted); }}
        .stat-card.critical .stat-value {{ color: var(--critical); }}
        .stat-card.general .stat-value {{ color: var(--general); }}

        .controls {{ display: flex; flex-wrap: wrap; gap: 14px; margin-bottom: clamp(20px, 3vw, 32px); align-items: center; }}
        .search-box {{ flex: 1 1 280px; min-width: 0; min-height: 56px; padding: 14px 22px; font: inherit; font-size: 1.05rem; color: var(--text); background: var(--surface); border: 1px solid var(--border); border-radius: 999px; transition: border-color .2s, background .2s; -webkit-appearance: none; appearance: none; }}
        .search-box::placeholder {{ color: var(--muted); opacity: .9; }}
        .search-box:hover {{ border-color: color-mix(in srgb, var(--accent) 50%, var(--border)); }}
        .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; padding: 6px; border-radius: 999px; background: var(--surface); border: 1px solid var(--border); }}
        .tab-btn {{ font: inherit; font-size: 1rem; font-weight: 600; min-height: 48px; padding: 8px 20px; border: 0; border-radius: 999px; background: transparent; color: var(--muted); cursor: pointer; transition: background .2s, color .2s, transform .15s; }}
        .tab-btn:hover {{ color: var(--text); background: var(--surface-hover); }}
        .tab-btn:active {{ transform: scale(0.97); }}
        .tab-btn.active {{ background: var(--accent-solid); color: var(--on-accent); box-shadow: 0 6px 20px color-mix(in srgb, var(--accent-solid) 45%, transparent); }}
        .count {{ margin-left: 6px; font-weight: 700; font-variant-numeric: tabular-nums; opacity: .9; }}

        .cards-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 380px), 1fr)); gap: clamp(14px, 2vw, 24px); }}
        .card {{ position: relative; min-width: 0; display: flex; flex-direction: column; justify-content: flex-start; gap: 12px; padding: clamp(18px, 2.6vw, 28px); border-radius: 26px; background: var(--surface); border: 1px solid var(--border); backdrop-filter: blur(12px); -webkit-backdrop-filter: blur(12px); box-shadow: var(--shadow); content-visibility: auto; contain-intrinsic-size: auto 260px; transition: transform .3s cubic-bezier(.2,.8,.2,1), background .3s, border-color .3s; }}
        .card::before {{ content: ""; position: absolute; left: 26px; right: 26px; top: 0; height: 3px; border-radius: 0 0 6px 6px; background: var(--general); }}
        .card.targeted-card::before {{ background: var(--targeted); }}
        .card.critical-card::before {{ background: var(--critical); }}
        .card:hover {{ transform: translateY(-4px); background: var(--surface-hover); border-color: color-mix(in srgb, var(--accent) 45%, var(--border)); }}
        .card:nth-child(-n+9) {{ animation: rise .7s cubic-bezier(.2,.8,.2,1) both; }}
        .card:nth-child(2) {{ animation-delay: .05s; }} .card:nth-child(3) {{ animation-delay: .1s; }} .card:nth-child(4) {{ animation-delay: .15s; }}
        .card:nth-child(5) {{ animation-delay: .2s; }} .card:nth-child(6) {{ animation-delay: .25s; }} .card:nth-child(7) {{ animation-delay: .3s; }}
        .card:nth-child(8) {{ animation-delay: .35s; }} .card:nth-child(9) {{ animation-delay: .4s; }}

        .card-header {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; font-size: 0.88rem; margin: 0; }}
        .source-tag {{ font-weight: 700; color: var(--text); }}
        .date-tag {{ color: var(--muted); font-weight: 500; }}
        .badge {{ padding: 3px 10px; border-radius: 999px; font-weight: 700; font-size: 0.78rem; letter-spacing: 0.02em; }}
        .badge-new {{ background: var(--pill-new-bg); color: var(--pill-new-fg); }}
        .badge-infra {{ background: var(--pill-infra-bg); color: var(--pill-infra-fg); }}
        .badge-score {{ background: transparent; color: var(--muted); border: 1px solid var(--border); margin-left: auto; font-variant-numeric: tabular-nums; }}
        .card-title {{ font-size: clamp(1.3rem, 2.2vw, 1.55rem); font-weight: 700; line-height: 1.28; letter-spacing: -0.015em; margin: 0; overflow-wrap: anywhere; }}
        .card-title a {{ color: var(--text); text-decoration: none; background-image: linear-gradient(currentColor, currentColor); background-size: 0 2px; background-position: 0 100%; background-repeat: no-repeat; transition: background-size .3s ease; }}
        .card-title a:hover {{ background-size: 100% 2px; }}
        .cve-badge {{ display: inline-block; font-family: ui-monospace, "SF Mono", Consolas, monospace; font-size: 0.8em; font-weight: 600; padding: 1px 8px; border-radius: 8px; text-decoration: none; color: var(--general); background: color-mix(in srgb, var(--general) 14%, transparent); }}
        .card-desc {{ color: var(--muted); font-size: 1.02rem; line-height: 1.6; display: -webkit-box; -webkit-line-clamp: 4; -webkit-box-orient: vertical; overflow: hidden; overflow-wrap: anywhere; }}
        .ioc-container {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: auto; padding-top: 4px; }}
        .ioc-pill {{ text-decoration: none; font-family: ui-monospace, "SF Mono", Consolas, monospace; font-size: 0.8rem; font-weight: 600; color: var(--ioc); padding: 4px 10px; border-radius: 10px; background: color-mix(in srgb, var(--ioc) 12%, transparent); }}
        .no-data {{ grid-column: 1 / -1; text-align: center; padding: 64px 16px; font-size: 1.25rem; font-weight: 600; color: var(--muted); }}

        footer.sig {{ margin-top: clamp(32px, 5vw, 60px); padding-top: 20px; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.9rem; font-weight: 500; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px 24px; }}

        @media (max-width: 768px) {{
            .controls {{ display: contents; }}
            .search-box {{ display: block; width: 100%; margin-bottom: 12px; }}
            .tabs {{ position: sticky; top: 8px; z-index: 20; display: grid; grid-template-columns: repeat(4, 1fr); gap: 4px; width: 100%; margin-bottom: 18px; backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px); background: color-mix(in srgb, var(--bg) 82%, transparent); box-shadow: var(--shadow); }}
            .tab-btn {{ display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 6px 2px; font-size: 0.8rem; line-height: 1.15; min-height: 54px; }}
            .tab-btn .count {{ display: block; margin: 2px 0 0; font-size: 1.05rem; }}
            .stats-grid {{ grid-template-columns: repeat(2, 1fr); }}
            .stat-card {{ border-radius: 20px; }}
            .card {{ border-radius: 22px; }}
            .badge-score {{ margin-left: 0; }}
            body::before {{ animation: none; }}
        }}
        @media (hover: none) {{ .card:hover {{ transform: none; }} }}
        @media (prefers-reduced-motion: reduce) {{
            html {{ scroll-behavior: auto; }}
            body::before, .card, .status i {{ animation: none !important; }}
            .card, .tab-btn, .stat-card, .card-title a {{ transition: none !important; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <span class="status"><i aria-hidden="true"></i>{SOURCES_LABEL}</span>
            <h1>Cyber Digest</h1>
            <p class="last-update">Sincronizat la {now_ro_str}</p>
        </header>
        <div class="stats-grid">
            <div class="stat-card">
                <div class="stat-label">Total Alerte</div>
                <div class="stat-value">{total_all}</div>
            </div>
            <div class="stat-card targeted">
                <div class="stat-label">Infrastructură Vizată</div>
                <div class="stat-value">{total_targeted}</div>
            </div>
            <div class="stat-card critical">
                <div class="stat-label">Alerte Critice / Threat Intel</div>
                <div class="stat-value">{total_critical}</div>
            </div>
            <div class="stat-card general">
                <div class="stat-label">Alerte Generale Vulnerabilități</div>
                <div class="stat-value">{total_general}</div>
            </div>
        </div>
        <div class="controls">
            <input type="search" id="searchInput" class="search-box" aria-label="Căutare după termen, CVE sau IP" placeholder="Căutare după termen, CVE sau IP..." oninput="filterCards()">
            <div class="tabs">
                <button class="tab-btn active" data-cat="all" onclick="filterCategory('all', this)">Toate <span class="count">{total_all}</span></button>
                <button class="tab-btn" data-cat="targeted-card" onclick="filterCategory('targeted-card', this)">Vizate <span class="count">{total_targeted}</span></button>
                <button class="tab-btn" data-cat="critical-card" onclick="filterCategory('critical-card', this)">Critice <span class="count">{total_critical}</span></button>
                <button class="tab-btn" data-cat="general-card" onclick="filterCategory('general-card', this)">Generale <span class="count">{total_general}</span></button>
            </div>
        </div>
        <div class="cards-grid" id="cardsGrid">
            {generate_cards_html(categorized['targeted'], 'targeted-card')}
            {generate_cards_html(categorized['critical'], 'critical-card')}
            {generate_cards_html(categorized['general'], 'general-card')}
        </div>
        <p class="no-data" id="noMatch" hidden>Niciun rezultat pentru filtrul curent.</p>
        <footer class="sig"><span>Date din surse publice de securitate, agregate și ierarhizate automat.</span><span>Reîmprospătare automată de 2 ori pe zi</span></footer>
    </div>
    <script>
        let currentCategory = 'all';
setInterval(() => {{ if (!document.getElementById('searchInput').value) location.reload(); }}, 600000);
        function saveState() {{
            const q = document.getElementById('searchInput').value;
            const parts = [];
            if (currentCategory !== 'all') parts.push('cat=' + encodeURIComponent(currentCategory));
            if (q) parts.push('q=' + encodeURIComponent(q));
            history.replaceState(null, '', parts.length ? '#' + parts.join('&') : location.pathname + location.search);
        }}
        function restoreState() {{
            const p = new URLSearchParams(location.hash.slice(1));
            const cat = p.get('cat');
            const btn = cat && document.querySelector(`.tab-btn[data-cat="${{cat}}"]`);
            if (btn) filterCategory(cat, btn);
            if (p.get('q')) document.getElementById('searchInput').value = p.get('q');
            filterCards();
        }}
        function filterCategory(cat, btn) {{
            currentCategory = cat;
            document.querySelectorAll('.tab-btn').forEach(b => {{ b.classList.remove('active'); b.setAttribute('aria-pressed', 'false'); }});
            btn.classList.add('active');
            btn.setAttribute('aria-pressed', 'true');
            filterCards();
        }}
        function filterCards() {{
            const query = document.getElementById('searchInput').value.toLowerCase();
            const cards = document.querySelectorAll('.card');
            let visible = 0;
            cards.forEach(card => {{
                const text = card.innerText.toLowerCase();
                const matchesSearch = text.includes(query);
                const matchesCategory = (currentCategory === 'all') || card.classList.contains(currentCategory);
                const show = matchesSearch && matchesCategory;
                card.style.display = show ? 'flex' : 'none';
                if (show) visible++;
            }});
            document.getElementById('noMatch').hidden = visible > 0 || cards.length === 0;
            saveState();
        }}
        restoreState();
    </script>
</body>
</html>"""

    filename = "index.html"
    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(html_content)
        return filename
    except OSError:
        fallback = os.path.join(tempfile.gettempdir(), filename)
        with open(fallback, "w", encoding="utf-8") as f:
            f.write(html_content)
        return fallback

EXPORT_DIR = "out"
EXPORT_MAX_ITEMS = 120   # compact (zeci de KB): îl citesc widget-urile de pe telefon/tabletă, nu e arhivă

def build_json_export(categorized, generated_at=None):
    """Export JSON compact pentru consumatori automați (widget-uri). Ordinea: vizate, critice, generale,
    fiecare deja sortată după scor; maxim EXPORT_MAX_ITEMS articole în total."""
    stamp = (generated_at or datetime.datetime.now(datetime.timezone.utc)).isoformat(timespec="seconds")
    rows = []
    for key, code in (('targeted', 't'), ('critical', 'c'), ('general', 'g')):
        for art in categorized.get(key, []):
            d_ = art.get('date')
            rows.append({
                "title": art['title'], "link": art['link'], "source": art['source'],
                "date": d_.isoformat() if isinstance(d_, datetime.datetime) else None,
                "score": art.get('risk_score', 0), "cat": code, "new": bool(art.get('is_new')),
                "cves": list(art.get('iocs', {}).get('cves', []))[:3],
            })
    health = (LAST_CACHE or {}).get('feed_health', {}) if isinstance(LAST_CACHE, dict) else {}
    counts = {"all": sum(len(v) for v in categorized.values()),
              "targeted": len(categorized.get('targeted', [])),
              "critical": len(categorized.get('critical', [])),
              "general": len(categorized.get('general', []))}
    payload = {"version": 1, "generated_at": stamp, "counts": counts,
               "sources": {"ok": health.get('ok'), "total": health.get('total')},
               "items": rows[:EXPORT_MAX_ITEMS]}
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"

def write_json_export(categorized, out_dir=EXPORT_DIR):
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "digest_latest.json")
    fd, tmp = tempfile.mkstemp(dir=out_dir, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(build_json_export(categorized))
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path

# ==========================================
# 2) GENERATOR EMAIL MOBILE-BULLETPROOF
# ==========================================

def build_mobile_email_html(categorized):
    now_ro_str = datetime.datetime.now(TZ_RO).strftime('%d %b %Y, %H:%M')
    total_targeted = len(categorized['targeted'])
    total_critical = len(categorized['critical'])
    total_general = len(categorized['general'])
    total_all = total_targeted + total_critical + total_general

    top_alert_title = None
    for key in ('targeted', 'critical', 'general'):
        if categorized[key]:
            top_alert_title = categorized[key][0]['title']
            break
    preheader_text = (
        f"{total_all} alerte noi \u2022 {total_targeted} vizate \u2022 {total_critical} critice"
        + (f" \u2014 {top_alert_title}" if top_alert_title else "")
    )

    def render_badges_row(art):
        badges = []
        badges.append(
            f'<span style="display:inline-block; white-space:nowrap; background-color:#334155; '
            f'color:#38bdf8; padding:3px 8px; border-radius:4px; font-size:11px; font-weight:bold; '
            f'margin:0 6px 4px 0;">SCORE: {art.get("risk_score", 0)}</span>'
        )
        if art['is_new']:
            badges.append(
                '<span style="display:inline-block; white-space:nowrap; background-color:#10b981; '
                'color:#ffffff; padding:3px 8px; border-radius:4px; font-size:11px; font-weight:bold; '
                'margin:0 6px 4px 0;">NOU</span>'
            )
        if art.get('is_targeted_infra'):
            badges.append(
                '<span style="display:inline-block; white-space:nowrap; background-color:#a855f7; '
                'color:#ffffff; padding:3px 8px; border-radius:4px; font-size:11px; font-weight:bold; '
                'margin:0 6px 4px 0;">INFRA</span>'
            )
        return "".join(badges)

    def render_card(art, accent_color):
        art_date = art.get('date')
        if isinstance(art_date, datetime.datetime):
            date_str = art_date.astimezone(TZ_RO).strftime('%d %b, %H:%M')
        else:
            date_str = str(art_date)

        badges_html = render_badges_row(art)

        iocs_row = ""
        if art['iocs']['cves'] or art['iocs']['ips']:
            cve_txt = "".join([
                f'<span style="display:inline-block; white-space:nowrap; background-color:#0f172a; '
                f'color:#f43f5e; padding:2px 6px; border-radius:3px; font-family:monospace; '
                f'font-size:11px; border:1px solid #334155; margin:0 4px 4px 0;">{html.escape(c)}</span>'
                for c in art['iocs']['cves'][:3]
            ])
            iocs_row = f"""
            <tr>
                <td style="padding-top:6px; word-break:break-word; overflow-wrap:break-word;">
                    {cve_txt}
                </td>
            </tr>
            """

        link_safe = html.escape(art['link'])
        title_safe = html.escape(art['title'])
        desc_safe = html.escape(art['description'])
        source_safe = html.escape(art['source'])

        return f"""
        <tr>
            <td bgcolor="#1e293b" style="background-color:#1e293b; border:1px solid #334155; border-left:4px solid {accent_color}; border-radius:6px; padding:14px;">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="table-layout:fixed; width:100%;">
                    <tr>
                        <td style="font-size:12px; color:#94a3b8; padding-bottom:8px; word-break:break-word;">
                            <strong style="color:#cbd5e1;">{source_safe}</strong> &bull; {date_str}
                        </td>
                    </tr>
                    <tr>
                        <td style="padding-bottom:8px; line-height:1.6;">
                            {badges_html}
                        </td>
                    </tr>
                    <tr>
                        <td style="font-size:16px; font-weight:bold; padding-bottom:8px; line-height:1.4; word-break:break-word; overflow-wrap:break-word;">
                            <a href="{link_safe}" target="_blank" style="color:#ffffff; text-decoration:none; word-break:break-word;">{title_safe}</a>
                        </td>
                    </tr>
                    <tr>
                        <td style="font-size:14px; color:#94a3b8; line-height:1.5; word-break:break-word; overflow-wrap:break-word;">
                            {desc_safe}
                        </td>
                    </tr>
                    {iocs_row}
                </table>
            </td>
        </tr>
        <tr><td height="10" style="line-height:10px; font-size:10px;">&nbsp;</td></tr>
        """

    def render_section_rows(articles, accent_color, section_title):
        if not articles:
            return f"""
            <tr>
                <td bgcolor="#1e293b" style="padding:12px 16px; background-color:#1e293b; color:#94a3b8; font-size:14px; border-radius:6px;">
                    <strong>{html.escape(section_title)} (0):</strong> Nicio alertă în intervalul analizat.
                </td>
            </tr>
            <tr><td height="12" style="line-height:12px; font-size:12px;">&nbsp;</td></tr>
            """

        rows = [f"""
        <tr>
            <td style="padding-top:10px; padding-bottom:6px;">
                <span style="font-size:15px; font-weight:bold; color:{accent_color}; text-transform:uppercase;">
                    {html.escape(section_title)} ({len(articles)})
                </span>
            </td>
        </tr>
        """]

        for art in articles:
            rows.append(render_card(art, accent_color))

        return "\n".join(rows)

    email_html = f"""<!DOCTYPE html>
<html lang="ro" xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="color-scheme" content="dark light">
    <meta name="supported-color-schemes" content="dark light">
    <title>Cyber Security Intelligence</title>
    <!--[if mso]>
    <noscript>
        <xml>
            <o:OfficeDocumentSettings>
                <o:PixelsPerInch>96</o:PixelsPerInch>
            </o:OfficeDocumentSettings>
        </xml>
    </noscript>
    <style>
        table {{ border-collapse: collapse; }}
        td, a, span {{ font-family: Arial, Helvetica, sans-serif !important; }}
    </style>
    <![endif]-->
    <style>
        body, table, td, a {{ -webkit-text-size-adjust: 100%; -ms-text-size-adjust: 100%; }}
        table, td {{ mso-table-lspace: 0pt; mso-table-rspace: 0pt; }}
        img {{ -ms-interpolation-mode: bicubic; border: 0; }}
        body {{ margin: 0; padding: 0; width: 100% !important; height: 100% !important; }}
        a {{ text-decoration: none; }}
        @media only screen and (max-width: 600px) {{
            .email-container {{ width: 100% !important; max-width: 100% !important; }}
            .fluid-padding {{ padding-left: 14px !important; padding-right: 14px !important; }}
        }}
    </style>
</head>
<body style="margin:0; padding:0; background-color:#0f172a; font-family:-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color:#f8fafc;">
    <div style="display:none; max-height:0; overflow:hidden; mso-hide:all; font-size:1px; line-height:1px; color:#0f172a; opacity:0;">
        {html.escape(preheader_text)}
    </div>
    <div style="display:none; max-height:0; overflow:hidden; mso-hide:all;">
        &nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;
    </div>

    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0f172a" style="background-color:#0f172a;">
        <tr>
            <td align="center" style="padding:20px 0;">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="email-container" style="max-width:600px; width:100%;">

                    <tr>
                        <td bgcolor="#1e293b" class="fluid-padding" style="padding:20px; background-color:#1e293b; border-radius:8px 8px 0 0; border-bottom:1px solid #334155;">
                            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                                <tr>
                                    <td style="font-size:20px; font-weight:bold; color:#ffffff;">
                                        Cyber Security Intelligence
                                    </td>
                                </tr>
                                <tr>
                                    <td style="font-size:13px; color:#94a3b8; padding-top:4px;">
                                        Sincronizat la: {now_ro_str} &bull; {SOURCES_LABEL}
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>

                    <tr>
                        <td bgcolor="#1e293b" class="fluid-padding" style="background-color:#1e293b; padding:15px 20px; border-bottom:1px solid #334155;">
                            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                                <tr>
                                    <td width="25%" align="center" style="font-size:12px; color:#94a3b8; text-transform:uppercase; padding:4px;">
                                        Total<br><span style="font-size:18px; font-weight:bold; color:#ffffff;">{total_all}</span>
                                    </td>
                                    <td width="25%" align="center" style="font-size:12px; color:#94a3b8; text-transform:uppercase; padding:4px;">
                                        Vizate<br><span style="font-size:18px; font-weight:bold; color:#f59e0b;">{total_targeted}</span>
                                    </td>
                                    <td width="25%" align="center" style="font-size:12px; color:#94a3b8; text-transform:uppercase; padding:4px;">
                                        Critice<br><span style="font-size:18px; font-weight:bold; color:#ef4444;">{total_critical}</span>
                                    </td>
                                    <td width="25%" align="center" style="font-size:12px; color:#94a3b8; text-transform:uppercase; padding:4px;">
                                        Generale<br><span style="font-size:18px; font-weight:bold; color:#3b82f6;">{total_general}</span>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>

                    <tr>
                        <td bgcolor="#0f172a" class="fluid-padding" style="padding:20px; background-color:#0f172a;">
                            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                                {render_section_rows(categorized['targeted'], '#f59e0b', 'Infrastructură Vizată')}
                                {render_section_rows(categorized['critical'], '#ef4444', 'Alerte Critice / Threat Intel')}
                                {render_section_rows(categorized['general'], '#3b82f6', 'Alerte Generale Vulnerabilități')}
                            </table>
                        </td>
                    </tr>

                    <tr>
                        <td bgcolor="#0f172a" align="center" style="padding:20px; text-align:center; font-size:12px; color:#64748b; background-color:#0f172a; border-top:1px solid #1e293b;">
                            Generat automat de motorul Cyber Security Intelligence v4.8 &bull; Toate drepturile rezervate.
                        </td>
                    </tr>

                </table>
            </td>
        </tr>
    </table>
</body>
</html>"""
    return email_html

def html_to_plain_text(categorized):
    lines = [f"RAPORT ZILNIC CYBER SECURITY INTELLIGENCE ({SOURCES_LABEL.upper()})", "=" * 55, ""]
    for label, key in [("INFRASTRUCTURĂ VIZATĂ", "targeted"),
                        ("ALERTE CRITICE", "critical"),
                        ("ALERTE GENERALE", "general")]:
        lines.append(f"-- {label} ({len(categorized[key])}) --")
        if not categorized[key]:
            lines.append("  (nicio alertă în ultimele 36h)")
        for art in categorized[key]:
            art_date = art.get('date')
            if isinstance(art_date, datetime.datetime):
                date_ro = art_date.astimezone(TZ_RO).strftime('%d %b %Y, %H:%M')
            else:
                date_ro = str(art_date)
            lines.append(f"  [{art['source']}] (Score: {art['risk_score']}) {art['title']} ({date_ro})")
            lines.append(f"    {art['link']}")
        lines.append("")
    return "\n".join(lines)

def send_email(categorized):
    smtp_server = os.getenv("SMTP_SERVER")
    smtp_port = int(os.getenv("SMTP_PORT", 587))
    smtp_user = os.getenv("SMTP_USER")
    smtp_password = os.getenv("SMTP_PASSWORD")
    email_to_raw = os.getenv("EMAIL_TO")

    if not all([smtp_server, smtp_user, smtp_password, email_to_raw]):
        print("[!] Variabilele de mediu SMTP nu sunt complet configurate. Email-ul nu a fost trimis.")
        return False

    email_to_list = [addr.strip() for addr in email_to_raw.split(",") if addr.strip()]
    if not email_to_list:
        return False

    now_ro_str = datetime.datetime.now(TZ_RO).strftime('%d %b %Y')
    msg = MIMEMultipart("alternative")
    msg['Subject'] = Header(f"Raport Zilnic Cyber Security Intelligence - {now_ro_str}", "utf-8")
    msg['From'] = smtp_user
    msg['To'] = ", ".join(email_to_list)

    email_html_body = build_mobile_email_html(categorized)
    plain_body = html_to_plain_text(categorized)

    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(email_html_body, "html", "utf-8"))

    try:
        context = ssl.create_default_context()
        if smtp_port == 465:
            with smtplib.SMTP_SSL(smtp_server, smtp_port, timeout=15, context=context) as server:
                server.login(smtp_user, smtp_password)
                server.sendmail(smtp_user, email_to_list, msg.as_string())
        else:
            with smtplib.SMTP(smtp_server, smtp_port, timeout=15) as server:
                server.starttls(context=context)
                server.login(smtp_user, smtp_password)
                server.sendmail(smtp_user, email_to_list, msg.as_string())
        print("[+] Notificarea pe email optimizată pentru mobil a fost trimisă cu succes.")
        return True
    except Exception as e:
        print(f"[!] Eroare trimitere email: {e}")
        return False

def _alert_id(art):
    return art['link'] if art['link'] != '#' else f"{art['source']}::{art['title']}"

def select_push_alerts(categorized, cache, now_utc):
    """Alerte noi (necunoscute încă) cu scor >= NTFY_MIN_SCORE din categoriile targeted/critical.
    La prima rulare doar „însămânțează” lista, ca să nu primești zeci de notificări deodată."""
    notified = cache.setdefault('notified', {})
    first_run = not notified and not cache.get('notified_seeded')
    candidates = [a for k in ('targeted', 'critical') for a in categorized[k]
                  if a.get('risk_score', 0) >= NTFY_MIN_SCORE
                  and not (a.get('no_push') and not a.get('is_targeted_infra'))]
    fresh = [a for a in candidates if _alert_id(a) not in notified]
    for a in fresh:
        notified[_alert_id(a)] = now_utc.isoformat()
    for k in [k for k, v in notified.items() if _age_hours(v, now_utc) > LONG_WINDOW_HOURS]:
        del notified[k]
    cache['notified_seeded'] = True
    if first_run:
        print(f"[*] ntfy: prima rulare, {len(fresh)} alerte marcate ca deja cunoscute (fără notificări).")
        return []
    return sorted(fresh, key=lambda a: a.get('risk_score', 0), reverse=True)

def send_push(alerts):
    topic = os.getenv("NTFY_TOPIC")
    if not topic or not alerts:
        return False
    server = os.getenv("NTFY_SERVER", "https://ntfy.sh").rstrip("/")
    sent = 0
    for art in alerts[:NTFY_MAX_PER_RUN]:
        payload = {
            "topic": topic,
            "title": f"[{art.get('risk_score', 0)}] {art['source']}"[:100],
            "message": art['title'][:300],
            "priority": 4 if art.get('risk_score', 0) >= 100 else 3,
            "tags": ["rotating_light"] if art.get('is_targeted_infra') else ["warning"],
        }
        if art['link'] != '#':
            payload["click"] = art['link']
        try:
            req = urllib.request.Request(server, data=json.dumps(payload).encode("utf-8"),
                                         headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=10):
                sent += 1
        except Exception as e:
            print(f"[!] Eroare ntfy: {type(e).__name__}: {e}")
    extra = len(alerts) - NTFY_MAX_PER_RUN
    if extra > 0:
        print(f"[*] ntfy: încă {extra} alerte noi nu au fost trimise individual (limită {NTFY_MAX_PER_RUN}/rulare).")
    print(f"[+] ntfy: {sent} notificări trimise.")
    return sent > 0

def should_send_email(cache, now_ro):
    """Un singur email pe zi, la prima rulare de după 08:00 (ora RO) — nu depinde de minutul exact al rulării."""
    if os.getenv("FORCE_EMAIL", "false").lower() == "true":
        return True
    if cache.get('last_email_date') == now_ro.strftime('%Y-%m-%d'):
        return False
    return now_ro.hour >= 8

if __name__ == "__main__":
    print("[*] Rulare motor Cyber Security Intelligence v4.8 Enterprise Hub...")
    categorized_data = fetch_and_filter()
    saved_path = build_web_dashboard(categorized_data)
    print(f"[+] Dashboard web generat cu succes la: {saved_path}")
    try:
        print(f"[+] Export JSON generat la: {write_json_export(categorized_data)}")
    except Exception as e:  # exportul pentru widget-uri nu are voie să oprească digestul
        print(f"[!] Export JSON eșuat: {type(e).__name__}: {e}")

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    now_ro = datetime.datetime.now(TZ_RO)
    run_cache = LAST_CACHE

    send_push(select_push_alerts(categorized_data, run_cache, now_utc))

    if should_send_email(run_cache, now_ro):
        print("[*] Se inițiază trimiterea email-ului de notificare (corp dedicat, independent de index.html)...")
        if send_email(categorized_data):
            run_cache['last_email_date'] = now_ro.strftime('%Y-%m-%d')
    save_cache(run_cache)

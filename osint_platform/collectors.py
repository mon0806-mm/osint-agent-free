import hashlib, ipaddress, socket, re
from urllib.parse import urlparse, urljoin
from datetime import datetime, timezone
import requests
from bs4 import BeautifulSoup

UA = "OSINT-Agent-Free/2.0 (public-interest research; contact: local-user)"
MAX_BYTES = 1_500_000
TIMEOUT = (5, 15)
REDIRECTS = 5

class CollectionError(Exception): pass

def _public_host(host):
    if not host:
        raise CollectionError("Missing hostname")
    try:
        ip = ipaddress.ip_address(host)
        addresses = [ip]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            addresses = list({ipaddress.ip_address(x[4][0]) for x in infos})
        except socket.gaierror as e:
            raise CollectionError(f"DNS lookup failed: {e}")
    if not addresses:
        raise CollectionError("Hostname did not resolve")
    for ip in addresses:
        if not ip.is_global:
            raise CollectionError(f"Blocked non-public address: {ip}")
    return addresses

def validate_public_url(url):
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        raise CollectionError("Only HTTP and HTTPS URLs are permitted")
    if p.username or p.password:
        raise CollectionError("URLs containing credentials are blocked")
    if not p.hostname:
        raise CollectionError("URL has no hostname")
    if p.port and p.port not in (80, 443, 8080, 8443):
        raise CollectionError("Non-standard ports are blocked")
    _public_host(p.hostname)
    return url

def fetch_public_page(url):
    current = validate_public_url(url)
    history = []
    for _ in range(REDIRECTS + 1):
        validate_public_url(current)
        try:
            # Redirects are handled manually so each destination is validated.
            with requests.get(current, headers={"User-Agent": UA}, timeout=TIMEOUT,
                              allow_redirects=False, stream=True) as r:
                if r.is_redirect or r.is_permanent_redirect:
                    loc = r.headers.get("Location")
                    if not loc:
                        raise CollectionError("Redirect without Location header")
                    current = urljoin(current, loc)
                    history.append(current)
                    continue
                r.raise_for_status()
                chunks, total = [], 0
                for chunk in r.iter_content(65536):
                    total += len(chunk)
                    if total > MAX_BYTES:
                        raise CollectionError("Response exceeded 1.5 MB safety limit")
                    chunks.append(chunk)
                raw = b"".join(chunks)
                enc = r.encoding or "utf-8"
                html = raw.decode(enc, errors="replace")
                soup = BeautifulSoup(html, "html.parser")
                for tag in soup(["script","style","noscript","svg"]):
                    tag.decompose()
                title = soup.title.get_text(" ", strip=True) if soup.title else "(no title)"
                desc = ""
                meta = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
                if meta:
                    desc = meta.get("content","")
                text = soup.get_text(" ", strip=True)
                links = []
                for a in soup.find_all("a", href=True):
                    href = urljoin(current, a["href"])
                    if href.startswith(("http://","https://")):
                        links.append({"text":a.get_text(" ",strip=True)[:180], "url":href})
                return {
                    "url": current, "title": title, "description": desc[:1000],
                    "text": text[:20000], "links": links[:100],
                    "status_code": r.status_code, "content_type": r.headers.get("Content-Type",""),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "retrieved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "redirect_chain": history
                }
        except requests.RequestException as e:
            raise CollectionError(f"HTTP request failed: {e}")
    raise CollectionError("Too many redirects")

def domain_rdap(domain):
    domain = domain.strip().lower().rstrip(".")
    if not re.fullmatch(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
        raise CollectionError("Enter a valid public domain name")
    url = f"https://rdap.org/domain/{domain}"
    r = requests.get(url, headers={"User-Agent":UA}, timeout=TIMEOUT)
    r.raise_for_status()
    data = r.json()
    events = data.get("events", [])
    nameservers = [x.get("ldhName","") for x in data.get("nameservers",[])]
    return {"domain":domain, "handle":data.get("handle"), "status":data.get("status",[]),
            "nameservers":nameservers, "events":events, "url":url, "raw":data}

def crtsh_lookup(domain):
    domain = domain.strip().lower().lstrip("*.").rstrip(".")
    if not re.fullmatch(r"(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
        raise CollectionError("Enter a valid public domain name")
    url = "https://crt.sh/"
    r = requests.get(url, params={"q":f"%.{domain}","output":"json"},
                     headers={"User-Agent":UA}, timeout=(8,25))
    r.raise_for_status()
    try:
        rows = r.json()
    except ValueError:
        raise CollectionError("Certificate Transparency service returned non-JSON data")
    names = sorted({n.strip().lower() for row in rows for n in row.get("name_value","").splitlines()
                    if n.strip() and len(n.strip()) < 254})
    return {"domain":domain,"hostnames":names[:500],"count":len(names),"url":r.url}

def wayback_lookup(url):
    validate_public_url(url)
    api = "https://web.archive.org/cdx/search/cdx"
    r = requests.get(api, params={"url":url,"output":"json","filter":"statuscode:200",
                                  "fl":"timestamp,original,statuscode,mimetype","collapse":"digest"},
                     headers={"User-Agent":UA}, timeout=(8,25))
    r.raise_for_status()
    rows = r.json()
    return {"url":url,"snapshots":rows[1:101] if len(rows)>1 else [],
            "count":max(0,len(rows)-1),"api":r.url}

def compare_texts(text_a, text_b):
    import difflib
    a = set(re.findall(r"[a-z0-9]{3,}", text_a.lower()))
    b = set(re.findall(r"[a-z0-9]{3,}", text_b.lower()))
    union = a | b
    jaccard = len(a & b) / len(union) if union else 0.0
    seq = difflib.SequenceMatcher(None, text_a[:10000], text_b[:10000]).ratio()
    return {"token_jaccard":round(jaccard,4),"sequence_similarity":round(seq,4),
            "shared_terms":sorted(a & b)[:100],
            "caveat":"Similarity is a lead for analyst review, not proof of coordination or common control."}

def extract_indicators(page_url, html_text):
    soup = BeautifulSoup(html_text, "html.parser")
    emails = sorted(set(re.findall(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", html_text, re.I)))
    social = []
    for a in soup.find_all("a", href=True):
        u = a["href"]
        if any(x in u.lower() for x in ("facebook.com","instagram.com","x.com","twitter.com","youtube.com","tiktok.com","linkedin.com","telegram.me","t.me")):
            social.append(u)
    ids = sorted(set(re.findall(r"(?:UA-\\d{4,}-\\d+|G-[A-Z0-9]{6,}|GTM-[A-Z0-9]+|fbq\\(['\\\"]init['\\\"],\\s*['\\\"]\\d+)", html_text, re.I)))
    return {"emails":emails,"social_links":sorted(set(social))[:100],"tracking_ids":ids[:100],"source":page_url}

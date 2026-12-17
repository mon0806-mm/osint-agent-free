"""Core OSINT tools: page fetch, Internet Archive, RDAP, certificate transparency, evidence ledger."""
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from .net import HEADERS, TIMEOUT, http_get
from .parsing import visible_text
from .registry import FINDINGS, tool


@tool(
    "Fetch a public web page. Returns title, meta tags, text excerpt and outbound links.",
    {"url": {"type": "string"}},
    ["url"],
)
def fetch_page(url: str) -> dict:
    final_url, status, html = http_get(url)
    soup = BeautifulSoup(html, "html.parser")
    meta = {
        (m.get("property") or m.get("name")): m.get("content")
        for m in soup.find_all("meta")
        if (m.get("property") or m.get("name")) and m.get("content")
    }
    links = sorted({urljoin(final_url, a["href"]) for a in soup.find_all("a", href=True)})
    return {
        "final_url": final_url,
        "status": status,
        "title": soup.title.string.strip() if soup.title and soup.title.string else None,
        "meta": dict(list(meta.items())[:25]),
        "text_excerpt": visible_text(html)[:3500],
        "outbound_links": links[:40],
    }


@tool(
    "Find the closest Internet Archive snapshot of a URL, to check page history or deleted content.",
    {"url": {"type": "string"}},
    ["url"],
)
def wayback_lookup(url: str) -> dict:
    r = requests.get(
        "https://archive.org/wayback/available", params={"url": url}, headers=HEADERS, timeout=TIMEOUT
    )
    return r.json().get("archived_snapshots") or {"note": "no snapshot found"}


@tool(
    "Get domain registration data (registrar, creation/expiry dates, nameservers) via RDAP.",
    {"domain": {"type": "string"}},
    ["domain"],
)
def domain_rdap(domain: str) -> dict:
    r = requests.get(f"https://rdap.org/domain/{domain}", headers=HEADERS, timeout=TIMEOUT)
    if r.status_code != 200:
        return {"error": f"RDAP returned {r.status_code}"}
    d = r.json()
    registrar = None
    for entity in d.get("entities", []):
        if "registrar" in entity.get("roles", []):
            for v in entity.get("vcardArray", [None, []])[1]:
                if v[0] == "fn":
                    registrar = v[3]
    return {
        "events": [{e["eventAction"]: e["eventDate"]} for e in d.get("events", [])],
        "nameservers": [n["ldhName"] for n in d.get("nameservers", [])],
        "status": d.get("status"),
        "registrar": registrar,
    }


@tool(
    "List hostnames/subdomains seen in public TLS certificates for a domain (crt.sh).",
    {"domain": {"type": "string"}},
    ["domain"],
)
def cert_transparency(domain: str) -> dict:
    last = "unknown error"
    for _ in range(2):  # crt.sh is often slow or overloaded, so retry once
        try:
            r = requests.get(
                "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, headers=HEADERS, timeout=25
            )
            if r.status_code == 200:
                names = {n.strip() for row in r.json() for n in row["name_value"].split("\n")}
                return {"count": len(names), "hostnames": sorted(names)[:80]}
            last = f"crt.sh returned {r.status_code}"
        except (requests.RequestException, ValueError) as e:
            last = f"crt.sh unavailable ({type(e).__name__})"
    return {"error": last + ". Report this source as unavailable and do not guess."}


@tool(
    "Record one finding in the evidence ledger. Call once per supported claim.",
    {
        "claim": {"type": "string"},
        "source_url": {"type": "string"},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "reasoning": {"type": "string", "description": "Why the evidence supports the claim"},
    },
    ["claim", "source_url", "confidence", "reasoning"],
)
def record_finding(claim: str, source_url: str, confidence: str, reasoning: str) -> dict:
    if confidence not in ("low", "medium", "high"):
        raise ValueError("confidence must be low, medium or high")
    FINDINGS.append(
        {"claim": claim, "source": source_url, "confidence": confidence, "reasoning": reasoning}
    )
    return {"recorded": len(FINDINGS)}

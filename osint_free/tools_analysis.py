"""Analysis tools: content-overlap detection and shared-infrastructure indicators."""
import difflib
import re
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from .net import http_get
from .parsing import visible_text
from .registry import tool


def _shingles(text: str, n: int = 5) -> set[str]:
    words = re.findall(r"\w+", text.lower())
    return {" ".join(words[i : i + n]) for i in range(max(len(words) - n + 1, 0))}


def similarity(a: str, b: str) -> dict:
    """Word 5-gram Jaccard overlap plus a character-level sequence ratio."""
    sa, sb = _shingles(a), _shingles(b)
    union = sa | sb
    return {
        "shingle_jaccard": round(len(sa & sb) / len(union), 3) if union else 0.0,
        "shared_shingles": len(sa & sb),
        "sequence_ratio": round(difflib.SequenceMatcher(None, a[:5000].lower(), b[:5000].lower()).ratio(), 3),
    }


@tool(
    "Compare the visible text of two public pages for copied or coordinated content. "
    "High shingle_jaccard (>0.5) means heavy verbatim overlap; it shows copying, not who copied whom.",
    {"url_a": {"type": "string"}, "url_b": {"type": "string"}},
    ["url_a", "url_b"],
)
def compare_pages(url_a: str, url_b: str) -> dict:
    final_a, _, html_a = http_get(url_a)
    final_b, _, html_b = http_get(url_b)
    return {"final_url_a": final_a, "final_url_b": final_b, **similarity(visible_text(html_a), visible_text(html_b))}


ANALYTICS_PATTERNS = {
    "google_analytics_ua": r"\bUA-\d{4,10}-\d{1,4}\b",
    "google_analytics_4": r"\bG-[A-Z0-9]{8,12}\b",
    "google_tag_manager": r"\bGTM-[A-Z0-9]{4,8}\b",
    "adsense_publisher": r"\bca-pub-\d{10,20}\b",
}
SOCIAL_HOSTS = ("twitter.com", "x.com", "facebook.com", "t.me", "youtube.com", "linkedin.com", "instagram.com", "tiktok.com")


@tool(
    "Extract infrastructure indicators from a public page: analytics/ad IDs, social profile links, "
    "and contact emails shown on the page. The same ID on different sites is a lead, not proof of common operation.",
    {"url": {"type": "string"}},
    ["url"],
)
def extract_indicators(url: str) -> dict:
    final_url, _, html = http_get(url)
    ids = {name: sorted(set(re.findall(p, html))) for name, p in ANALYTICS_PATTERNS.items()}
    soup = BeautifulSoup(html, "html.parser")
    links = {urljoin(final_url, a["href"]) for a in soup.find_all("a", href=True)}
    social = sorted(l for l in links if any(h in l for h in SOCIAL_HOSTS))
    emails = sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", visible_text(html))))[:20]
    return {
        "final_url": final_url,
        "analytics_ids": {k: v for k, v in ids.items() if v},
        "social_links": social[:30],
        "emails_on_page": emails,
    }

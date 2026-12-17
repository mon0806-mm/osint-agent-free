"""Safe HTTP helpers: public addresses only, bounded response size, redirects re-checked."""
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests

HEADERS = {"User-Agent": "osint-agent/0.2 (open-source research tool)"}
TIMEOUT = 15
MAX_BYTES = 2_000_000
MAX_REDIRECTS = 3


def check_public(url: str) -> str:
    """Reject non-http(s) URLs and hosts resolving to non-public addresses (SSRF guard)."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Only http(s) URLs are allowed")
    try:
        infos = socket.getaddrinfo(p.hostname, None)
    except socket.gaierror as e:
        raise ValueError(f"Cannot resolve host: {p.hostname}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not ip.is_global:
            raise ValueError("Blocked: URL resolves to a non-public address")
    return url


def http_get(url: str) -> tuple[str, int, str]:
    """GET a public URL. Returns (final_url, status_code, body_text)."""
    for _ in range(MAX_REDIRECTS + 1):
        check_public(url)
        r = requests.get(url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=False, stream=True)
        if r.is_redirect and r.headers.get("Location"):
            url = urljoin(url, r.headers["Location"])
            r.close()
            continue
        body = b""
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) >= MAX_BYTES:
                break
        r.close()
        return url, r.status_code, body.decode(r.encoding or "utf-8", errors="replace")
    raise ValueError("Too many redirects")

"""HTML helpers."""
from bs4 import BeautifulSoup


def visible_text(html: str) -> str:
    """Human-visible text of a page with scripts and styles removed."""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    return " ".join(soup.get_text(" ").split())

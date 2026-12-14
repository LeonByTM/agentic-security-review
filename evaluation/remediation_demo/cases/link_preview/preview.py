"""Link preview helper: fetches a URL submitted by a user and extracts the page title."""
import re
import ssl
import urllib.request
from html import unescape

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
MAX_BYTES = 200_000


def _context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fetch(url: str) -> str:
    """Download up to MAX_BYTES of the page at `url` (user supplied)."""
    with urllib.request.urlopen(url, timeout=5, context=_context()) as resp:
        return resp.read(MAX_BYTES).decode("utf-8", errors="replace")


def title_of(html: str) -> str:
    m = TITLE_RE.search(html)
    return unescape(m.group(1).strip()) if m else ""


def preview(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        raise ValueError("unsupported scheme")
    html = fetch(url)
    return {"url": url, "title": title_of(html)[:200]}

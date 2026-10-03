import re
from dataclasses import dataclass, field
from urllib.parse import urljoin

from selectolax.parser import HTMLParser

from torsearch.onion import label_of, normalize_url

_WS = re.compile(r"[ \t\r\f\v ]+")
MAX_HREFS = 2000
_SKIP_SCHEMES = ("javascript:", "data:")


@dataclass
class ParsedPage:
    title: str = ""
    meta: dict[str, str] = field(default_factory=dict)
    lang: str | None = None
    text: str = ""
    links: list[tuple[str, str]] = field(default_factory=list)
    # Link targets off the onion network (clearnet, magnet:, mailto:, ...), kept only
    # for entity extraction.
    hrefs: list[tuple[str, str]] = field(default_factory=list)
    favicon_url: str | None = None


def clean_text(s: str) -> str:
    lines = (_WS.sub(" ", line).strip() for line in s.splitlines())
    return "\n".join(line for line in lines if line)


def _one_line(s: str) -> str:
    return " ".join(s.split())


def _external(href: str, base: str) -> str | None:
    try:
        url = urljoin(base, href.strip())
    except ValueError:
        return None
    if not url or url.lower().startswith(_SKIP_SCHEMES) or label_of(url) is not None:
        return None
    return url


def parse_html(html: str, base_url: str) -> ParsedPage:
    page = ParsedPage()
    if not html.strip():
        return page
    tree = HTMLParser(html)

    title = tree.css_first("title")
    page.title = _one_line(title.text())[:500] if title else ""

    for m in tree.css("meta"):
        attrs = m.attributes
        key = (attrs.get("name") or attrs.get("property") or attrs.get("http-equiv") or "").strip().lower()
        content = attrs.get("content")
        if key and content:
            page.meta[key] = content.strip()[:2000]

    root = tree.css_first("html")
    if root is not None:
        page.lang = (root.attributes.get("lang") or "").strip().lower()[:16] or None

    base = base_url
    base_el = tree.css_first("base[href]")
    if base_el is not None and base_el.attributes.get("href"):
        base = urljoin(base_url, base_el.attributes["href"])

    links: dict[str, str] = {}
    hrefs: dict[str, str] = {}
    for a in tree.css("a[href]"):
        href = a.attributes.get("href") or ""
        if url := normalize_url(href, base=base):
            if url not in links:
                links[url] = _one_line(a.text())[:300]
        elif len(hrefs) < MAX_HREFS and (ext := _external(href, base)) and ext not in hrefs:
            hrefs[ext] = _one_line(a.text())[:300]
    page.links = list(links.items())
    page.hrefs = list(hrefs.items())

    for link in tree.css("link[rel]"):
        rels = (link.attributes.get("rel") or "").lower().split()
        if "icon" in rels:
            page.favicon_url = normalize_url(link.attributes.get("href") or "", base=base)
            break

    for node in tree.css("script, style, noscript, template"):
        node.decompose()
    body = tree.body or tree.root
    page.text = clean_text(body.text(separator="\n")) if body is not None else ""
    return page


def parse_text(text: str) -> ParsedPage:
    return ParsedPage(text=clean_text(text))

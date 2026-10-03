"""Front-page previews that show layout, colours and text, and never an image.

Chromium gets no network of its own: every request goes through a route handler that answers
only the onion's main document and its same-onion stylesheets, fetched by `serve` (the Tor
Fetcher in production), and aborts everything else - images, media, fonts, scripts, frames,
other hosts. JavaScript is off. Raster images that need no request (data: URIs anywhere, in
frames, SVG or shadow DOM) are refused by Chromium itself (imagesEnabled=false). What that
leaves, vector drawing - inline SVG, SVG documents in object/embed/iframe - is hidden twice:
by a stylesheet placed first in the served HTML, whose !important rules sit in the first
cascade layer and so beat every !important rule in the page's stylesheets, whatever the
selector; and after load by the same overrides written inline on every element, which beat
the page's own style="... !important". Declarative shadow roots and meta refresh are disarmed
in the served HTML, since the first would escape both and the second could swap the page
after the inline pass.
"""
import io
import json
import re
from dataclasses import dataclass
from typing import Awaitable, Callable

from PIL import Image
from playwright.async_api import Browser, Playwright, Route
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

from torsearch.fetch import FetchSession
from torsearch.onion import label_of, root_url

VIEWPORT = {"width": 1280, "height": 800}
THUMB_WIDTH = 400
JPEG_QUALITY = 70
LAUNCH_ARGS = [
    "--blink-settings=imagesEnabled=false",
    "--disable-remote-fonts",
    "--host-resolver-rules=MAP * ~NOTFOUND",  # everything is answered by the route handler
    "--disable-dev-shm-usage",
]
CSS_TYPES = frozenset({"text/css", "text/plain"})
DOCUMENT_TYPES = frozenset({"text/html", "application/xhtml+xml", "text/plain"})

_HIDDEN = "img, input[type=image]"  # hidden in place, keeping the layout
_GONE = "svg, canvas, video, audio, picture, object, embed, iframe, frame, frameset"
# Every property that can paint an image, or delay an override (transition, animation).
_NO_IMAGE = {
    "transition": "none", "animation": "none", "background-image": "none", "border-image-source": "none",
    "list-style-image": "none", "mask-image": "none", "-webkit-mask-image": "none",
    "-webkit-mask-box-image-source": "none", "filter": "none", "backdrop-filter": "none",
}
_DECLS = " ".join(f"{p}: {v} !important;" for p, v in _NO_IMAGE.items())
HIDE_IMAGES_CSS = (
    "<style>@layer localscanner-no-images {"
    f" {_HIDDEN} {{ visibility: hidden !important; }}"
    f" {_GONE} {{ display: none !important; }}"
    f" *, *::before, *::after, *::marker {{ {_DECLS} }}"
    " * { content: normal !important; } *::before, *::after { content: none !important; }"
    " *::marker { content: normal !important; } }</style>"
)
INLINE_OVERRIDES_JS = f"""() => {{
  const props = {json.dumps([*_NO_IMAGE.items(), ("content", "normal")])};
  for (const el of document.querySelectorAll("*")) {{
    if (!el.style) continue;
    for (const [p, v] of props) el.style.setProperty(p, v, "important");
    if (el.matches({json.dumps(_GONE)})) el.style.setProperty("display", "none", "important");
    else if (el.matches({json.dumps(_HIDDEN)})) el.style.setProperty("visibility", "hidden", "important");
  }}
}}"""
_DOCTYPE = re.compile(r"^﻿?\s*(<!doctype[^>]*>)?", re.IGNORECASE)
# Attribute names are matched case-insensitively and never entity-decoded, so renaming them in
# the text reliably disarms them: shadowrootmode (declarative shadow DOM) and http-equiv
# (meta refresh, meta CSP).
_DISARM = re.compile(r"shadowroot|http-equiv", re.IGNORECASE)


class RenderError(Exception):
    pass


@dataclass
class Served:
    """A fetched document or stylesheet, decoded; or why it couldn't be fetched."""
    status: int | None = None
    content_type: str = ""
    text: str = ""
    error: str | None = None


Serve = Callable[[str, str], Awaitable[Served]]  # (url, "document" | "stylesheet")


def tor_serve(session: FetchSession) -> Serve:
    async def serve(url: str, kind: str) -> Served:
        res = await session.get(url, allow_types=DOCUMENT_TYPES if kind == "document" else CSS_TYPES)
        if res.error or res.status is None:
            return Served(error=res.error or "no response")
        if res.redirect_to:  # same-host redirects are followed; nothing leaves the onion
            return Served(error="redirects off the onion")
        return Served(status=res.status, content_type=res.content_type, text=res.text())
    return serve


async def launch(playwright: Playwright) -> Browser:
    return await playwright.chromium.launch(args=LAUNCH_ARGS)


def prepare_document(html: str) -> str:
    """The page with shadow roots and http-equiv disarmed, and HIDE_IMAGES_CSS as its very first
    stylesheet (after any doctype, so the page keeps its rendering mode), which makes its
    cascade layer the first one declared."""
    html = _DISARM.sub(lambda m: "x-" + m.group(0), html)
    end = _DOCTYPE.match(html).end()
    return html[:end] + HIDE_IMAGES_CSS + html[end:]


def _body(served: Served, kind: str) -> tuple[str, str]:
    if kind == "stylesheet":
        return "text/css; charset=utf-8", served.text
    if served.content_type == "text/plain":
        return "text/plain; charset=utf-8", served.text
    return "text/html; charset=utf-8", prepare_document(served.text)


async def render(browser: Browser, label: str, serve: Serve, *, timeout: float) -> tuple[bytes, bytes]:
    """Screenshot the onion's front page: (JPEG at viewport size, JPEG THUMB_WIDTH wide)."""
    main_error: list[str] = []
    main_served = False

    async def handle(route: Route) -> None:
        nonlocal main_served
        req = route.request
        kind = req.resource_type
        try:
            main_frame = req.frame.parent_frame is None
        except Exception:  # a navigation whose frame doesn't exist yet is a subframe's
            main_frame = False
        if label_of(req.url) != label or not (kind == "stylesheet" or (kind == "document" and main_frame)):
            await route.abort("blockedbyclient")
            return
        try:
            served = await serve(req.url, kind)
        except Exception as exc:  # noqa: BLE001 - an unanswered route would hang the page
            served = Served(error=f"internal_error:{type(exc).__name__}")
        if served.error is not None:
            if kind == "document":
                main_error.append(served.error)
            await route.abort("failed")
            return
        content_type, body = _body(served, kind)
        await route.fulfill(
            status=served.status, body=body.encode("utf-8"),
            headers={"content-type": content_type, "x-content-type-options": "nosniff"},
        )
        if kind == "document":
            main_served = True

    context = await browser.new_context(
        viewport=VIEWPORT, java_script_enabled=False, service_workers="block", accept_downloads=False,
        bypass_csp=True,
    )
    try:
        await context.route("**/*", handle)
        page = await context.new_page()
        try:
            await page.goto(root_url(label), wait_until="load", timeout=timeout * 1000)
        except PlaywrightTimeoutError:
            if not main_served:  # a slow stylesheet still leaves a page worth showing
                raise RenderError("timeout") from None
        except Exception as exc:
            if main_error:
                raise RenderError(main_error[0]) from None
            raise RenderError(str(exc).splitlines()[0][:200]) from exc
        await page.evaluate(INLINE_OVERRIDES_JS)
        png = await page.screenshot(type="png", timeout=timeout * 1000)
    finally:
        await context.close()
    return to_jpegs(png)


def to_jpegs(png: bytes) -> tuple[bytes, bytes]:
    image = Image.open(io.BytesIO(png)).convert("RGB")
    full = io.BytesIO()
    image.save(full, "JPEG", quality=JPEG_QUALITY)
    thumb = image.resize((THUMB_WIDTH, round(image.height * THUMB_WIDTH / image.width)), Image.LANCZOS)
    small = io.BytesIO()
    thumb.save(small, "JPEG", quality=JPEG_QUALITY)
    return full.getvalue(), small.getvalue()

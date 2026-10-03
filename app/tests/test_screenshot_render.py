"""The renderer must never show anything an image could come from. The fixture page paints pure
red through every route an image can take - fetched, data: URIs, CSS with !important and
id-specific selectors trying to win back, SVG, canvas via script, frames, video posters - on a
white page, and the screenshot must contain no red pixel."""
import base64
import io
from urllib.parse import quote

import pytest

pytest.importorskip("playwright.async_api")

from PIL import Image  # noqa: E402
from playwright.async_api import async_playwright  # noqa: E402

from helpers import label  # noqa: E402
from torsearch.screenshot.render import THUMB_WIDTH, RenderError, Served, launch, render  # noqa: E402

A, B = label(1), label(2)
ROOT = f"http://{A}.onion/"


def _red_png() -> str:
    buf = io.BytesIO()
    Image.new("RGB", (60, 60), (255, 0, 0)).save(buf, "PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


RED = _red_png()
RED_SVG = "data:image/svg+xml," + quote(
    '<svg xmlns="http://www.w3.org/2000/svg" width="60" height="60"><rect width="60" height="60" fill="#f00"/></svg>'
)
PAGE = f"""<!doctype html><html><head><title>Fixture</title>
<meta http-equiv="refresh" content="0; url=/red.html">
<link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="http://{B}.onion/other.css">
<style>
  div.box {{ width: 60px; height: 60px; display: inline-block; }}
  #bg {{ background-image: url({RED}) !important; }}
  #bgnet {{ background: url(/red.png); }}
  #before::before {{ content: url({RED}) !important; }}
  #el {{ content: url({RED}) !important; }}
  body img#shown, body svg#svgshown, body iframe#frame {{ visibility: visible !important; display: inline !important; }}
  ul#list {{ list-style-image: url({RED_SVG}) !important; }}
  #border {{ border: 20px solid; border-image: url({RED}) 20 !important; }}
  #filtered {{ filter: url(#redimage) !important; }}
</style></head>
<body style="background: #fff; margin: 0">
<p id="styled">styled by the onion's own stylesheet</p>
<img src="/red.png" width="60" height="60"><img src="{RED}" width="60" height="60">
<img id="shown" src="{RED}" width="60" height="60"><input type="image" src="{RED}" width="60" height="60">
<div class="box" id="bg"></div><div class="box" id="bgnet"></div><div class="box" id="before"></div>
<div class="box" id="el"></div><div class="box" id="border"></div><div class="box" id="filtered">x</div>
<ul id="list"><li>item</li></ul>
<svg id="svgshown" width="60" height="60"><rect width="60" height="60" fill="#f00"/></svg>
<svg width="60" height="60"><image href="{RED}" width="60" height="60" style="visibility: visible"/>
  <filter id="redimage"><feImage href="{RED}"/></filter></svg>
<canvas id="c" width="60" height="60"></canvas>
<script>
  document.getElementById("c").getContext("2d").fillStyle = "#f00";
  document.getElementById("c").getContext("2d").fillRect(0, 0, 60, 60);
  document.body.style.background = "#f00";
</script>
<iframe id="frame" src="/frame.html" width="80" height="80"></iframe>
<iframe srcdoc="&lt;img src=&quot;{RED}&quot; width=60 height=60&gt;" width="80" height="80"></iframe>
<video poster="{RED}" width="60" height="60"></video>
<object data="{RED_SVG}" type="image/svg+xml" width="60" height="60"></object>
<embed src="{RED_SVG}" type="image/svg+xml" width="60" height="60">
<table background="{RED}" width="60" height="60"><tr><td>t</td></tr></table>
<img src="{RED}" width="60" height="60" style="visibility: visible !important; display: inline !important">
<div class="box" style="background-image: url({RED}) !important"></div>
<div class="box" style="transition: all 9999s !important; background-image: url({RED}) !important"></div>
<svg width="60" height="60" style="display: inline !important"><rect width="60" height="60" fill="#f00"/></svg>
<ol><li style="list-style-image: url({RED_SVG}) !important">inline marker</li></ol>
<object data="{RED_SVG}" type="image/svg+xml" width="60" height="60" style="display: inline !important"></object>
<iframe srcdoc="&lt;svg width=60 height=60&gt;&lt;rect width=60 height=60 fill=red&gt;&lt;/svg&gt;"
  style="display: inline !important" width="80" height="80"></iframe>
<div><template shadowrootmode="closed"><svg width="60" height="60"><rect width="60" height="60" fill="#f00"/></svg>
  <img src="{RED}" width="60" height="60"></template></div>
<div><template SHADOWROOTMODE="open"><style>div {{ background: #f00 }}</style><div>red in a shadow root</div></template></div>
</body></html>"""
SITE_CSS = "#styled { color: #00f; font-size: 40px; }"
FILES = {
    ROOT: ("text/html", PAGE),
    ROOT + "site.css": ("text/css", SITE_CSS),
    ROOT + "frame.html": ("text/html", "<body style='background: #f00'></body>"),
    ROOT + "red.html": ("text/html", "<body style='background: #f00'></body>"),
    ROOT + "red.png": ("text/css", "not served"),
    f"http://{B}.onion/other.css": ("text/css", "body { background: #f00 !important }"),
}


@pytest.fixture
async def browser():
    async with async_playwright() as pw:
        b = await launch(pw)
        yield b
        await b.close()


def fixture_serve(requested: list[str]):
    async def serve(url: str, kind: str) -> Served:
        requested.append(url)
        ctype, text = FILES[url]
        return Served(status=200, content_type=ctype, text=text)
    return serve


def pixels(jpeg: bytes) -> Image.Image:
    return Image.open(io.BytesIO(jpeg)).convert("RGB")


async def test_no_image_ever_reaches_the_screenshot_and_only_the_page_and_its_css_are_fetched(browser):
    requested: list[str] = []
    image, thumb = await render(browser, A, fixture_serve(requested), timeout=30)
    shot = pixels(image)
    colors = shot.getcolors(shot.width * shot.height)
    red = [c for n, c in colors if c[0] > 180 and c[1] < 90 and c[2] < 90]
    assert red == [], f"{sum(n for n, c in colors if c in red)} red pixels"
    assert any(c[2] > 180 and c[0] < 90 and c[1] < 90 for _, c in colors), "own stylesheet (blue text) not applied"
    assert requested == [ROOT, ROOT + "site.css"]
    assert pixels(thumb).width == THUMB_WIDTH


RASTER_PAGE = f"""<!doctype html><body style="background: #fff">
<img src="{RED}" width="60" height="60"><img src="{RED_SVG}" width="60" height="60">
<input type="image" src="{RED}" width="60" height="60"><video poster="{RED}" width="60" height="60"></video>
<div style="width: 60px; height: 60px; background-image: url({RED})"></div>
<div style="width: 60px; height: 60px; border: 20px solid; border-image: url({RED}) 20"></div>
<ul style="list-style-image: url({RED_SVG})"><li>x</li></ul>
<svg width="60" height="60"><image href="{RED}" width="60" height="60"/></svg>
<iframe srcdoc="&lt;img src=&quot;{RED}&quot; width=60 height=60&gt;" width="80" height="80"></iframe>
</body>"""


async def test_chromium_itself_refuses_raster_images_without_the_css_layers(browser, monkeypatch):
    """imagesEnabled=false is the layer that keeps photos out even where CSS can't reach."""
    import torsearch.screenshot.render as render_module

    monkeypatch.setattr(render_module, "HIDE_IMAGES_CSS", "")
    monkeypatch.setattr(render_module, "INLINE_OVERRIDES_JS", "() => {}")

    async def serve(url: str, kind: str) -> Served:
        return Served(status=200, content_type="text/html", text=RASTER_PAGE)

    image, _ = await render(browser, A, serve, timeout=30)
    colors = pixels(image).getcolors(1280 * 800)
    assert not [c for _, c in colors if c[0] > 180 and c[1] < 90 and c[2] < 90]


async def test_a_failed_front_page_fetch_is_a_render_error(browser):
    async def serve(url: str, kind: str) -> Served:
        return Served(error="socks")

    with pytest.raises(RenderError, match="socks"):
        await render(browser, A, serve, timeout=30)


async def test_plain_text_front_page_is_rendered_as_text(browser):
    async def serve(url: str, kind: str) -> Served:
        return Served(status=200, content_type="text/plain", text="<style>body{background:#f00}</style> plain")

    image, _ = await render(browser, A, serve, timeout=30)
    colors = pixels(image).getcolors(1280 * 800)
    assert not [c for _, c in colors if c[0] > 180 and c[1] < 90 and c[2] < 90]

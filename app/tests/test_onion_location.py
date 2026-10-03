import io
import zipfile

import httpx

from helpers import label, make_fetcher
from torsearch.config import Settings
from torsearch.fetch import FetchResult
from torsearch.seeder.base import SeedContext
from torsearch.seeder.catalog import default_sources
from torsearch.seeder.onion_location import OnionLocationSource, onions_from_response, parse_tranco_zip

A, B, C = label(1), label(2), label(3)


def tranco_zip(domains: list[str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("top-1m.csv", "".join(f"{i},{d}\n" for i, d in enumerate(domains, 1)))
    return buf.getvalue()


def test_parse_tranco_zip_takes_top_n():
    assert parse_tranco_zip(tranco_zip(["a.com", "b.org", "c.net"]), 2) == ["a.com", "b.org"]


def test_onions_from_response_reads_header_alt_svc_and_meta():
    res = FetchResult(
        url="https://x/", final_url="https://x/", status=200, content_type="text/html",
        headers={
            "onion-location": f"http://{A}.onion/path",
            "alt-svc": f'h2="{B}.onion:443"; ma=86400',
            "content-type": "text/html",
        },
        body=f'<meta http-equiv="Onion-Location" content="http://{C}.onion/">'.encode(),
    )
    assert onions_from_response(res) == {A, B, C}
    assert onions_from_response(FetchResult(url="u", final_url="u")) == set()


async def test_harvest_checks_each_domain():
    def handler(req):
        host = req.url.host
        if host == "tranco-list.eu":
            return httpx.Response(200, headers={"content-type": "application/zip"},
                                  content=tranco_zip(["example.com", "test.org", "nothing.net", "extra.io"]))
        if host == "example.com":
            return httpx.Response(200, headers={"onion-location": f"http://{A}.onion/", "content-type": "text/html"})
        if host == "test.org":
            return httpx.Response(200, headers={"content-type": "text/html"},
                                  content=f'<meta http-equiv="onion-location" content="http://{B}.onion/">'.encode())
        if host == "extra.io":
            raise AssertionError("beyond top_n")
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<p>nothing</p>")

    ctx = SeedContext(fetcher=make_fetcher(handler, max_bytes=50_000_000), settings=Settings())
    got = await OnionLocationSource(top_n=3).harvest(ctx)
    assert {(c.label, c.ref) for c in got} == {(A, "https://example.com/"), (B, "https://test.org/")}
    assert all(c.source == "onion-location" for c in got)


def test_default_sources_include_onion_location():
    assert "onion-location" in [s.name for s in default_sources(Settings())]

import httpx
import pytest
from python_socks import ProxyConnectionError, ProxyError
from python_socks._protocols.errors import ReplyError

from helpers import label, make_fetcher
from torsearch.fetch import classify_exception, socks_transport
from torsearch.tor_pool import TorEndpoint

A = label(1)
B = label(2)
ROOT = f"http://{A}.onion/"


async def fetch(handler, url=ROOT, max_bytes=10_000, **kw):
    fetcher = make_fetcher(handler, max_bytes=max_bytes)
    async with fetcher.session(A) as s:
        return await s.get(url, **kw)


async def test_ok_html_response():
    def handler(req):
        return httpx.Response(
            200, headers={"Content-Type": "text/html; charset=utf-8", "Server": "nginx"},
            content=b"<title>hi</title>",
        )
    r = await fetch(handler)
    assert r.status == 200 and r.error is None and r.reachable
    assert r.content_type == "text/html"
    assert r.headers["server"] == "nginx"
    assert r.text() == "<title>hi</title>"
    assert r.url == ROOT and r.tor_instance == "t1" and r.latency_ms >= 0


async def test_non_text_content_is_not_downloaded():
    r = await fetch(lambda req: httpx.Response(200, headers={"content-type": "image/png"}, content=b"\x89PNG"))
    assert r.error == "bad_content_type" and r.body == b"" and r.reachable


async def test_any_type_allowed_when_allow_types_is_none():
    r = await fetch(
        lambda req: httpx.Response(200, headers={"content-type": "image/png"}, content=b"\x89PNG"),
        allow_types=None,
    )
    assert r.error is None and r.body == b"\x89PNG"


async def test_too_large_keeps_truncated_prefix_and_flags_error():
    r = await fetch(
        lambda req: httpx.Response(200, headers={"content-type": "text/html"}, content=b"x" * 3000),
        max_bytes=1000,
    )
    assert r.error == "too_large" and len(r.body) == 1000


async def test_text_decodes_declared_charset():
    r = await fetch(lambda req: httpx.Response(
        200, headers={"content-type": "text/html; charset=iso-8859-1"}, content="café".encode("latin-1")
    ))
    assert r.text() == "café"


async def test_text_falls_back_to_utf8_on_unknown_charset():
    r = await fetch(lambda req: httpx.Response(
        200, headers={"content-type": "text/html; charset=x-bogus"}, content=b"ok\xff"
    ))
    assert r.text().startswith("ok")


async def test_same_host_redirect_followed_cross_host_reported():
    def handler(req):
        if req.url.path == "/":
            return httpx.Response(302, headers={"location": "/home"})
        return httpx.Response(302, headers={"location": f"http://{B}.onion/"})
    r = await fetch(handler)
    assert r.status == 302
    assert r.redirect_to == f"http://{B}.onion/"
    assert r.final_url == f"http://{A}.onion/home"
    assert r.error is None


async def test_request_headers_go_only_to_the_original_host():
    seen = []

    def handler(req):
        seen.append((req.url.host, req.headers.get("authorization")))
        if req.url.path == "/start":
            return httpx.Response(302, headers={"location": "/next"})
        if req.url.path == "/next":
            return httpx.Response(302, headers={"location": "https://cdn.example/file"})
        return httpx.Response(200, headers={"content-type": "text/plain"}, content=b"ok")

    r = await fetch(handler, url="https://api.example/start", same_host_only=False,
                    headers={"Authorization": "Bearer secret"})
    assert r.status == 200
    assert seen == [("api.example", "Bearer secret"), ("api.example", "Bearer secret"), ("cdn.example", None)]


async def test_redirect_loop_is_flagged():
    r = await fetch(lambda req: httpx.Response(302, headers={"location": "/"}))
    assert r.error == "redirect_loop"


async def test_max_redirects_zero_returns_redirect_without_error():
    r = await fetch(lambda req: httpx.Response(301, headers={"location": "/x"}), max_redirects=0)
    assert r.status == 301 and r.error is None


async def test_timeout_is_classified():
    def handler(req):
        raise httpx.ConnectTimeout("slow")
    r = await fetch(handler)
    assert r.error == "timeout" and not r.reachable


async def test_tor_extended_socks_error_code_is_recorded():
    """python-socks 2.8.x (the pinned range) never sets error_code for a Tor extended
    reply: ConnectReply.loads raises ReplyError('Invalid reply code: 0XF0') with
    error_code=None, and AsyncioProxy._connect re-raises it as
    ProxyError(that_ReplyError, error_code=None). classify_exception must recover the
    code by parsing it out of the message in that case.
    """
    def handler(req):
        raise ProxyError(ReplyError("Invalid reply code: 0XF0"), error_code=None)
    r = await fetch(handler)
    assert r.error == "socks" and r.socks_error == 0xF0 and not r.reachable


async def test_socks_error_with_a_real_error_code_is_used_as_is():
    def handler(req):
        raise ProxyError("Connection refused by destination host", error_code=0x05)
    r = await fetch(handler)
    assert r.error == "socks" and r.socks_error == 0x05 and not r.reachable


async def test_socks_transport_is_api_compatible_with_installed_python_socks():
    """Regression: every other test in this file swaps in httpx.MockTransport and never
    touches python_socks, so a real API break between httpx-socks and python-socks was
    invisible to the suite while making every live Tor fetch fail identically.

    httpx-socks passes proxy_ssl=... into python_socks's Proxy.create(); python-socks>=3.0
    dropped that parameter from AnyioProxy.__init__, so every real (non-mocked) request
    raised TypeError before any socket I/O happened, and classify_exception's catch-all
    turned it into a generic "http_error" - indistinguishable from a normal failure.
    python-socks is pinned to <3.0 in pyproject.toml to keep this working.

    No network access is required: connecting to a closed local port fails fast, but the
    TypeError (when the bug is present) happens during object construction, before any
    socket is opened.
    """
    ep = TorEndpoint("t1", "127.0.0.1", 1)  # nothing listens here
    transport = socks_transport(ep, "iso-key")
    client = httpx.AsyncClient(transport=transport, timeout=2)
    try:
        with pytest.raises(Exception) as exc_info:
            await client.get("http://example.onion/")
    finally:
        await client.aclose()
    assert not isinstance(exc_info.value, TypeError), (
        f"socks_transport raised {exc_info.value!r} - httpx-socks/python-socks API mismatch"
    )


def test_classify_walks_exception_chain():
    try:
        try:
            raise ProxyConnectionError("no tor")
        except ProxyConnectionError as inner:
            raise httpx.ConnectError("wrapped") from inner
    except httpx.ConnectError as outer:
        assert classify_exception(outer) == ("tor_unreachable", None, False)


def test_classify_genuine_transport_errors_as_http_error():
    # httpx.HTTPError family, OSError and ssl errors are real transport failures, not
    # programming bugs - I3.
    assert classify_exception(httpx.ReadError("reset")) == ("http_error", None, True)
    assert classify_exception(ConnectionResetError("reset")) == ("http_error", None, True)
    import ssl
    assert classify_exception(ssl.SSLError("bad cert")) == ("http_error", None, True)


def test_classify_unexpected_exception_is_internal_error_not_http_error():
    # Before I3, any non-proxy/timeout exception - including plain bugs like a TypeError
    # from a library incompatibility (exactly how the python-socks 3.x break went
    # unnoticed) - silently became "http_error". That must not happen any more.
    assert classify_exception(ValueError("x")) == ("internal_error", None, True)
    assert classify_exception(TypeError("bad args")) == ("internal_error", None, True)
    assert classify_exception(AttributeError("nope")) == ("internal_error", None, True)


async def test_internal_error_is_logged_once_per_type_and_annotated_with_type_name(caplog):
    calls = {"n": 0}

    def handler(req):
        calls["n"] += 1
        raise TypeError(f"boom {calls['n']}")

    with caplog.at_level("ERROR"):
        r1 = await fetch(handler)
        r2 = await fetch(handler)
    assert r1.error == "internal_error:TypeError"
    assert r2.error == "internal_error:TypeError"
    assert sum("unclassified" in rec.message for rec in caplog.records) == 1

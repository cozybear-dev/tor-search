"""HTTP fetching through the Tor SOCKS pool with size caps and error classification."""
import logging
import re
import ssl
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx
from httpx_socks import AsyncProxyTransport
from python_socks import ProxyConnectionError, ProxyError, ProxyTimeoutError

from torsearch.tor_pool import TorEndpoint, TorPool

log = logging.getLogger(__name__)

TEXT_TYPES = frozenset({"text/html", "application/xhtml+xml", "text/plain"})
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
TOR_SOCKS_ERRORS = {
    0xF0: "onion descriptor not found",
    0xF1: "onion descriptor invalid",
    0xF2: "introduction failed",
    0xF3: "rendezvous failed",
    0xF4: "missing client auth",
    0xF5: "wrong client auth",
    0xF6: "invalid onion address",
    0xF7: "introduction timed out",
}
_CHARSET = re.compile(r"charset=[\"']?([\w.:-]+)", re.IGNORECASE)
_logged_exception_types: set[type] = set()


@dataclass
class FetchResult:
    url: str
    final_url: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = ""
    body: bytes = b""
    error: str | None = None
    socks_error: int | None = None
    redirect_to: str | None = None
    latency_ms: int = 0
    tor_instance: str = ""

    @property
    def reachable(self) -> bool:
        return self.status is not None

    def text(self) -> str:
        m = _CHARSET.search(self.headers.get("content-type", ""))
        charset = m.group(1) if m else "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


_REPLY_CODE_RE = re.compile(r"reply code:\s*0x([0-9a-f]{2})", re.IGNORECASE)


def _socks_error_code(e: ProxyError) -> int | None:
    """python-socks 2.8.x's ConnectReply.loads raises ReplyError('Invalid reply code:
    0X..') with error_code=None for any reply byte outside its ReplyCode enum -
    which is exactly the range Tor's extended SOCKS errors (0xF0-0xF7) live in.
    AsyncioProxy._connect re-raises that as ProxyError(reply_error, error_code=None),
    so the code has to be recovered from the message text instead.
    """
    code = getattr(e, "error_code", None)
    if code is not None:
        return int(code)
    m = _REPLY_CODE_RE.search(str(e))
    return int(m.group(1), 16) if m else None


# Real transport/HTTP failures - as opposed to programming errors or library
# incompatibilities (I3). ssl.SSLError is itself an OSError subclass but is listed for
# clarity.
TRANSPORT_ERROR_TYPES = (httpx.HTTPError, OSError, ssl.SSLError)


def _exception_chain(exc: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    seen: set[int] = set()
    e: BaseException | None = exc
    while e is not None and id(e) not in seen:
        seen.add(id(e))
        chain.append(e)
        e = e.__cause__ or e.__context__
    return chain


def classify_exception(exc: BaseException) -> tuple[str, int | None, bool]:
    """Return (error, socks_code, tor_ok). tor_ok=False means the Tor instance itself failed.

    Genuine transport/HTTP errors map to "http_error" (or a more specific category).
    Anything else - a TypeError from a library incompatibility, an AttributeError from a
    bug - maps to "internal_error" instead of being swallowed as "http_error"; that
    silent mapping is exactly how the python-socks 3.x break went unnoticed.
    """
    chain = _exception_chain(exc)
    for e in chain:
        if isinstance(e, ProxyConnectionError):
            return "tor_unreachable", None, False
        if isinstance(e, ProxyTimeoutError):
            return "timeout", None, True
        if isinstance(e, ProxyError):
            return "socks", _socks_error_code(e), True
        if isinstance(e, (httpx.TimeoutException, TimeoutError)):
            return "timeout", None, True
    if any(isinstance(e, TRANSPORT_ERROR_TYPES) for e in chain):
        return "http_error", None, True
    return "internal_error", None, True


TransportFactory = Callable[[TorEndpoint, str], httpx.AsyncBaseTransport]


def socks_transport(ep: TorEndpoint, isolation_key: str) -> httpx.AsyncBaseTransport:
    # verify=False: onion HTTPS certificates are almost always self-signed.
    return AsyncProxyTransport.from_url(TorPool.proxy_url(ep, isolation_key), rdns=True, verify=False)


class Fetcher:
    def __init__(
        self, pool: TorPool, *, timeout: float, max_bytes: int, user_agent: str,
        transport_factory: TransportFactory = socks_transport,
    ):
        self.pool = pool
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.user_agent = user_agent
        self.transport_factory = transport_factory

    def session(self, isolation_key: str, exclude: frozenset[str] = frozenset()) -> "FetchSession":
        ep = self.pool.pick(isolation_key, exclude)
        client = httpx.AsyncClient(
            transport=self.transport_factory(ep, isolation_key),
            timeout=self.timeout,
            headers={
                "User-Agent": self.user_agent,
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1",
            },
            follow_redirects=False,
        )
        return FetchSession(self.pool, ep, client, self.max_bytes)


class FetchSession:
    """One circuit (endpoint + isolation key) reused for several requests."""

    def __init__(self, pool: TorPool, ep: TorEndpoint, client: httpx.AsyncClient, max_bytes: int):
        self.pool = pool
        self.ep = ep
        self.client = client
        self.max_bytes = max_bytes

    async def __aenter__(self) -> "FetchSession":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.client.aclose()

    async def get(
        self, url: str, *, allow_types: frozenset[str] | None = TEXT_TYPES, max_bytes: int | None = None,
        same_host_only: bool = True, max_redirects: int = 5, headers: dict[str, str] | None = None,
    ) -> FetchResult:
        started = time.monotonic()
        current = url
        origin = urlsplit(url).hostname
        res: FetchResult | None = None
        for hop in range(max_redirects + 1):
            # Extra headers (API credentials) go only to the host they were meant for, never
            # along a redirect to another host (api.github.com -> codeload.github.com).
            hop_headers = headers if urlsplit(current).hostname == origin else None
            try:
                res = await self._get_once(current, allow_types, max_bytes or self.max_bytes, hop_headers)
            except Exception as exc:  # noqa: BLE001 - every failure becomes a classified result
                error, code, tor_ok = classify_exception(exc)
                self.pool.report(self.ep, tor_ok)
                if error == "internal_error":
                    error = f"internal_error:{type(exc).__name__}"
                    if type(exc) not in _logged_exception_types:
                        _logged_exception_types.add(type(exc))
                        log.exception("unclassified exception fetching %s", current)
                res = FetchResult(url=url, final_url=current, error=error, socks_error=code)
                break
            self.pool.report(self.ep, True)
            location = res.headers.get("location")
            if res.status not in REDIRECT_CODES or not location:
                break
            target = urljoin(current, location)
            if same_host_only and urlsplit(target).hostname != urlsplit(current).hostname:
                res.redirect_to = target
                break
            if hop == max_redirects:
                if max_redirects:
                    res.error = "redirect_loop"
                break
            current = target
        assert res is not None
        res.url = url
        res.latency_ms = int((time.monotonic() - started) * 1000)
        res.tor_instance = self.ep.name
        return res

    async def _get_once(self, url: str, allow_types, max_bytes: int, headers: dict[str, str] | None) -> FetchResult:
        async with self.client.stream("GET", url, headers=headers) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            ctype = headers.get("content-type", "").split(";")[0].strip().lower()
            res = FetchResult(
                url=url, final_url=str(r.url), status=r.status_code, headers=headers, content_type=ctype
            )
            if r.status_code in REDIRECT_CODES:
                return res
            if allow_types is not None and ctype and ctype not in allow_types:
                res.error = "bad_content_type"
                return res
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    res.error = "too_large"
                    res.body = bytes(buf[:max_bytes])
                    return res
            res.body = bytes(buf)
            return res

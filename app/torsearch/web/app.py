from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from torsearch.cache import ExpiringLRU
from torsearch.config import get_settings, split_csv
from torsearch.db import create_pool
from torsearch.web.routes import admin, onions, osint, search

ROUTERS = (search.router, onions.router, osint.router, admin.router)

SAFE_METHODS = frozenset({"GET", "HEAD"})
# Ranked word-search matches, so paging through them doesn't search again; a search's
# results can lag new crawls by this much.
SEARCH_CACHE_TTL = 300


async def _reject_cross_site_unsafe_requests(request: Request, call_next):
    """CSRF / DNS-rebinding guard (I5).

    There is no auth (acceptable for a 127.0.0.1-only tool) and no CSRF token, so any
    page a browser has open can otherwise auto-submit state-changing requests here
    (`/admin/rules` + `/admin/apply-rules` can purge the entire index). A non-GET/HEAD
    request whose Origin - or, when Origin is absent, Referer - doesn't match this
    request's own Host is rejected. A request with neither header (curl, most
    non-browser clients, and the test client by default) passes through untouched:
    only a browser sending a real cross-site form/fetch carries one of these.
    """
    if request.method not in SAFE_METHODS:
        origin = request.headers.get("origin") or request.headers.get("referer")
        if origin is not None and urlsplit(origin).netloc != request.headers.get("host", ""):
            return PlainTextResponse("cross-site request rejected", status_code=403)
    return await call_next(request)


def create_app(pool=None) -> FastAPI:
    settings = get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        owned = None
        if app.state.pool is None:
            owned = app.state.pool = await create_pool(get_settings().database_url, max_size=20)
        yield
        if owned is not None:
            await owned.close()

    app = FastAPI(title="localscanner", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.pool = pool
    app.state.search_cache = ExpiringLRU(maxsize=128, ttl=SEARCH_CACHE_TTL)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=split_csv(settings.allowed_hosts))
    app.middleware("http")(_reject_cross_site_unsafe_requests)
    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
    for router in ROUTERS:
        app.include_router(router)
    return app

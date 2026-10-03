from datetime import datetime, timezone
from pathlib import Path

from fastapi import Request
from fastapi.templating import Jinja2Templates

from torsearch.fetch import TOR_SOCKS_ERRORS

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def ago(dt: datetime | None) -> str:
    if dt is None:
        return "never"
    seconds = int((datetime.now(timezone.utc) - dt).total_seconds())
    if seconds < 0:
        return "in the future"
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return f"{seconds // size}{unit} ago"
    return f"{seconds}s ago"


def dt(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M") if value else "—"


def socks(code: int | None) -> str:
    return "" if code is None else TOR_SOCKS_ERRORS.get(code, hex(code))


def filesize(n: int | None) -> str:
    if not isinstance(n, int) or n < 0:
        return ""
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if size < 1024 or unit == "PiB":
            break
        size /= 1024
    return f"{n} B" if unit == "B" else f"{size:.1f} {unit}"


TEMPLATES.env.filters.update(ago=ago, dt=dt, socks=socks, filesize=filesize)


async def get_conn(request: Request):
    async with request.app.state.pool.acquire() as conn:
        yield conn


UNSEEN_ALERTS_CAP = 1000  # a noisy watchlist's backfill can leave far more unseen


async def render(request: Request, conn, name: str, *, status_code: int = 200, **ctx):
    unseen = await conn.fetchval(
        f"SELECT count(*) FROM (SELECT FROM alerts WHERE NOT seen LIMIT {UNSEEN_ALERTS_CAP}) t"
    )
    ctx["unseen_alerts"] = f"{unseen}+" if unseen >= UNSEEN_ALERTS_CAP else str(unseen or "")
    return TEMPLATES.TemplateResponse(request, name, ctx, status_code=status_code)

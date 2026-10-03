from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol

from torsearch.config import Settings
from torsearch.fetch import Fetcher, FetchResult
from torsearch.onion import extract_onions


@dataclass(frozen=True)
class Candidate:
    label: str
    source: str
    ref: str | None = None


@dataclass
class SeedContext:
    fetcher: Fetcher
    settings: Settings


class Source(Protocol):
    name: str
    interval: timedelta

    async def harvest(self, ctx: SeedContext) -> list[Candidate]: ...


class SourceError(RuntimeError):
    pass


def candidates_from_text(
    text: str, source: str, ref: str | None = None, exclude: frozenset[str] = frozenset()
) -> list[Candidate]:
    return [Candidate(lbl, source, ref) for lbl in sorted(extract_onions(text) - set(exclude))]


async def fetch_url(
    ctx: SeedContext, url: str, *, max_bytes: int = 20_000_000, headers: dict[str, str] | None = None,
) -> FetchResult:
    async with ctx.fetcher.session(f"seed:{url}") as session:
        return await session.get(url, allow_types=None, max_bytes=max_bytes, same_host_only=False, headers=headers)


def require_ok(res: FetchResult) -> FetchResult:
    if res.error or res.status is None or res.status >= 400:
        raise SourceError(f"{res.url}: {res.error or res.status}")
    return res

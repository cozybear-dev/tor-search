"""Onions in the events of a public MISP feed (threat-intel reports: ransomware, C2s, leak sites)."""
import asyncio
import json
from datetime import timedelta

from torsearch.onion import extract_onions
from torsearch.seeder.base import Candidate, SeedContext, SourceError, fetch_url, require_ok


class MispFeedSource:
    """A MISP feed directory holds manifest.json (event uuid -> metadata) and one
    <uuid>.json per event. Every event is re-read each run (CIRCL's feed is ~1,700), over
    a few fixed circuits rather than a fresh one per request. A failing event is skipped."""
    CONCURRENCY = 4
    MAX_EVENT_BYTES = 50_000_000

    def __init__(self, name: str, base_url: str, interval: timedelta = timedelta(days=7)):
        self.name, self.base_url, self.interval = name, base_url.rstrip("/") + "/", interval

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        res = require_ok(await fetch_url(ctx, self.base_url + "manifest.json"))
        try:
            uuids = list(json.loads(res.text()))
        except ValueError as exc:
            raise SourceError(f"{self.name}: bad manifest ({exc})") from exc
        sem = asyncio.Semaphore(self.CONCURRENCY)

        async def event(i: int, uuid: str) -> tuple[str, str | None]:
            url = f"{self.base_url}{uuid}.json"
            async with sem:
                async with ctx.fetcher.session(f"seed:{self.name}:{i % self.CONCURRENCY}") as session:
                    r = await session.get(url, allow_types=None, max_bytes=self.MAX_EVENT_BYTES, same_host_only=False)
            ok = not r.error and r.status is not None and r.status < 400
            return url, r.text() if ok else None

        found: dict[str, str] = {}
        failed = 0
        for url, text in await asyncio.gather(*(event(i, u) for i, u in enumerate(uuids))):
            if text is None:
                failed += 1
                continue
            for lbl in extract_onions(text):
                found.setdefault(lbl, url)
        if uuids and failed == len(uuids):
            raise SourceError(f"{self.name}: all {failed} events failed")
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]

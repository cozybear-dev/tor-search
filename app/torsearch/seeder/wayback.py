"""Historical onions from the Wayback Machine's captures of tor2web gateway domains."""
import asyncio
import logging
from datetime import timedelta

from torsearch.onion import extract_onions
from torsearch.seeder.base import Candidate, SeedContext, SourceError, fetch_url

log = logging.getLogger(__name__)

# Gateways that served onions as <label>.onion.<tld>. Almost all are defunct, so what they
# yield is a record of onions that existed, not a list of live ones.
GATEWAYS = (
    "onion.ly", "onion.ws", "onion.pet", "onion.si", "onion.dog", "onion.re", "onion.foundation",
    "onion.sh", "onion.link", "onion.to", "tor2web.io", "onion.city", "onion.cab", "onion.moe",
)
CDX_URL = (
    "https://web.archive.org/cdx/search/cdx?url={gateway}&matchType=domain"
    "&fl=original&collapse=urlkey&limit=200000"
)
# The CDX API answers 429 to rapid-fire queries, and big domains sometimes stall or time
# out before the first byte, then succeed a minute later; so pause between gateways and
# retry a failed one after a longer backoff.
PAUSE_SECONDS = 2.0
RETRY_PAUSE_SECONDS = 60.0
ATTEMPTS = 3


class WaybackGatewaySource:
    name = "wayback-tor2web"
    interval = timedelta(days=7)
    MAX_BYTES = 60_000_000

    def __init__(self, gateways=GATEWAYS):
        self.gateways = tuple(gateways)

    async def _query(self, ctx: SeedContext, url: str) -> tuple[str | None, str | None]:
        """(body text, None) on success, else (None, last error) after ATTEMPTS tries."""
        error = None
        for attempt in range(ATTEMPTS):
            if attempt:
                await asyncio.sleep(RETRY_PAUSE_SECONDS)
            res = await fetch_url(ctx, url, max_bytes=self.MAX_BYTES)
            if not res.error and res.status is not None and res.status < 400:
                return res.text(), None
            error = res.error or f"status {res.status}"
        return None, error

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        found: dict[str, str] = {}
        failed: dict[str, str] = {}
        for i, gateway in enumerate(self.gateways):
            if i:
                await asyncio.sleep(PAUSE_SECONDS)
            url = CDX_URL.format(gateway=gateway)
            text, error = await self._query(ctx, url)
            if text is None:
                failed[gateway] = error
                continue
            for lbl in extract_onions(text):
                found.setdefault(lbl, url)
        if failed:
            log.warning("%s: gateways failed after %d attempts: %s", self.name, ATTEMPTS, failed)
        if self.gateways and len(failed) == len(self.gateways):
            raise SourceError(f"{self.name}: all {len(failed)} gateway queries failed ({error})")
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]

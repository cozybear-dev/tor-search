"""Find onions that clearnet sites advertise via Onion-Location / Alt-Svc / meta tags."""
import asyncio
import csv
import io
import re
import zipfile
from datetime import timedelta

from torsearch.fetch import FetchResult
from torsearch.onion import extract_onions, label_of
from torsearch.seeder.base import Candidate, SeedContext, fetch_url, require_ok

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
_META = re.compile(r"<meta[^>]+http-equiv\s*=\s*[\"']?onion-location[^>]*>", re.IGNORECASE)


def parse_tranco_zip(data: bytes, top_n: int) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        name = next(n for n in z.namelist() if n.endswith(".csv"))
        with z.open(name) as f:
            reader = csv.reader(io.TextIOWrapper(f, encoding="utf-8"))
            domains = []
            for row in reader:
                if len(row) >= 2:
                    domains.append(row[1].strip())
                if len(domains) >= top_n:
                    break
    return domains


def onions_from_response(res: FetchResult) -> set[str]:
    found: set[str] = set()
    location = res.headers.get("onion-location")
    if location and (lbl := label_of(location.strip())):
        found.add(lbl)
    found |= extract_onions(res.headers.get("alt-svc", ""))
    if res.body and "html" in res.content_type:
        for tag in _META.findall(res.text()):
            found |= extract_onions(tag)
    return found


class OnionLocationSource:
    name = "onion-location"
    interval = timedelta(days=7)

    def __init__(self, top_n: int, concurrency: int = 32, circuits: int = 8):
        self.top_n, self.concurrency, self.circuits = top_n, concurrency, circuits

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        tranco = require_ok(await fetch_url(ctx, TRANCO_URL, max_bytes=50_000_000))
        domains = parse_tranco_zip(tranco.body, self.top_n)
        sem = asyncio.Semaphore(self.concurrency)
        found: dict[str, str] = {}

        async def check(i: int, domain: str) -> None:
            url = f"https://{domain}/"
            async with sem:
                async with ctx.fetcher.session(f"seed:onion-location:{i % self.circuits}") as session:
                    res = await session.get(
                        url, allow_types=None, max_bytes=65536, same_host_only=False, max_redirects=3
                    )
            for lbl in onions_from_response(res):
                found.setdefault(lbl, url)

        await asyncio.gather(*(check(i, d) for i, d in enumerate(domains)))
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]

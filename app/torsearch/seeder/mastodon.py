"""Onions posted under hashtags on a Mastodon instance's public tag timelines."""
import json
from datetime import timedelta
from urllib.parse import quote

from torsearch.onion import extract_onions
from torsearch.seeder.base import Candidate, SeedContext, SourceError, require_ok

TAGS = ("onion", "tor", "darkweb", "ransomware", "onionservice", "deepweb")
PAGE_SIZE = 40


class MastodonTagSource:
    """Newest posts per tag, paged back with max_id. Many instances (infosec.exchange,
    ioc.exchange) only serve tag timelines to logged-in users; mastodon.social doesn't."""

    def __init__(
        self, name: str = "mastodon", instance: str = "mastodon.social", tags=TAGS, pages: int = 5,
        interval: timedelta = timedelta(days=1),
    ):
        self.name, self.instance, self.tags, self.pages, self.interval = name, instance, tuple(tags), pages, interval

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        found: dict[str, str] = {}
        failures, last_error = 0, None
        async with ctx.fetcher.session(f"seed:{self.name}") as session:
            for tag in self.tags:
                max_id = ""
                for page in range(self.pages):
                    url = f"https://{self.instance}/api/v1/timelines/tag/{quote(tag)}?limit={PAGE_SIZE}{max_id}"
                    res = await session.get(url, allow_types=None, max_bytes=5_000_000, same_host_only=False)
                    try:
                        posts = json.loads(require_ok(res).text())
                        if not isinstance(posts, list):
                            raise ValueError(f"not a timeline: {str(posts)[:100]}")
                    except (SourceError, ValueError) as exc:
                        if page == 0:
                            failures, last_error = failures + 1, str(exc)
                        break
                    for post in posts:
                        for lbl in extract_onions(json.dumps(post)):
                            found.setdefault(lbl, post.get("url") or url)
                    if len(posts) < PAGE_SIZE:
                        break
                    max_id = f"&max_id={posts[-1]['id']}"
        if self.tags and failures == len(self.tags):
            raise SourceError(f"{self.name}: all {failures} tag timelines failed ({last_error})")
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]

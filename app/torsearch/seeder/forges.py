"""Onion-list repos on code forges other than GitHub, found through their search APIs."""
import json
from datetime import timedelta
from urllib.parse import quote_plus

from torsearch.seeder.base import Candidate, SeedContext, SourceError, fetch_url, require_ok
from torsearch.seeder.sources import is_node_list, scan_archives

FORGE_QUERIES = ("onion", "darkweb", "deepweb")


class ForgeSearchSource:
    """Search a forge for each query, paging through every match (up to MAX_PAGES), then
    download and scan each matching repo's archive. Subclasses supply the forge's search
    URL and how to read a repo's archive URL off one search result."""
    PAGE_SIZE = 50
    MAX_PAGES = 10
    MAX_REPO_BYTES = 40_000_000
    CONCURRENCY = 4

    def __init__(self, name: str, base_url: str, queries=FORGE_QUERIES, interval: timedelta = timedelta(days=7)):
        self.name, self.base_url, self.queries, self.interval = name, base_url.rstrip("/"), tuple(queries), interval

    def search_url(self, query: str, page: int) -> str:
        raise NotImplementedError

    def items(self, payload) -> list[dict]:
        raise NotImplementedError

    def archive(self, item: dict) -> tuple[str, str, str] | None:
        """(repo, archive URL, web URL prefix for files in it), or None for an empty repo."""
        raise NotImplementedError

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        archives: dict[str, tuple[str, str]] = {}
        calls = failures = 0
        last_error = None
        for query in self.queries:
            for page in range(1, self.MAX_PAGES + 1):
                calls += 1
                res = await fetch_url(ctx, self.search_url(query, page), max_bytes=5_000_000)
                try:
                    items = self.items(json.loads(require_ok(res).text()))
                except (SourceError, ValueError, KeyError, TypeError) as exc:
                    failures, last_error = failures + 1, str(exc)
                    break
                for item in items:
                    if (found := self.archive(item)) and not is_node_list(found[0]):
                        repo, url, ref_base = found
                        archives[repo] = (url, ref_base)
                if len(items) < self.PAGE_SIZE:
                    break
        if calls and failures == calls:
            raise SourceError(f"{self.name}: all {failures} searches failed ({last_error})")
        found = await scan_archives(ctx, archives, max_bytes=self.MAX_REPO_BYTES, concurrency=self.CONCURRENCY)
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]


class GiteaSearchSource(ForgeSearchSource):
    """Gitea/Forgejo forges such as Codeberg."""

    def search_url(self, query: str, page: int) -> str:
        return (f"{self.base_url}/api/v1/repos/search?q={quote_plus(query)}"
                f"&limit={self.PAGE_SIZE}&page={page}&sort=updated&order=desc")

    def items(self, payload) -> list[dict]:
        return payload["data"]

    def archive(self, item: dict) -> tuple[str, str, str] | None:
        repo, branch = item["full_name"], item.get("default_branch")
        if not branch or item.get("empty"):
            return None
        return repo, f"{self.base_url}/{repo}/archive/{branch}.tar.gz", f"{self.base_url}/{repo}/src/branch/{branch}"


class GitlabSearchSource(ForgeSearchSource):
    """GitLab instances; public project archives download without a token."""

    def search_url(self, query: str, page: int) -> str:
        return (f"{self.base_url}/api/v4/projects?search={quote_plus(query)}"
                f"&per_page={self.PAGE_SIZE}&page={page}&order_by=last_activity_at")

    def items(self, payload) -> list[dict]:
        if not isinstance(payload, list):
            raise ValueError(f"not a project list: {str(payload)[:100]}")
        return payload

    def archive(self, item: dict) -> tuple[str, str, str] | None:
        repo, branch = item["path_with_namespace"], item.get("default_branch")
        if not branch:
            return None
        return (repo, f"{self.base_url}/api/v4/projects/{item['id']}/repository/archive.tar.gz",
                f"{self.base_url}/{repo}/-/blob/{branch}")

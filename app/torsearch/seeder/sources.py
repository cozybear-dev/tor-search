import asyncio
import io
import json
import re
import tarfile
import zipfile
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import quote_plus

from selectolax.parser import HTMLParser

from torsearch.blocklist import parse_entry
from torsearch.config import Settings
from torsearch.onion import extract_onions, label_of
from torsearch.seeder.base import (
    Candidate, SeedContext, SourceError, candidates_from_text, fetch_url, require_ok,
)

DAY = timedelta(days=1)


ZIP_MAGIC = b"PK\x03\x04"
MAX_ZIP_MEMBER_BYTES = 200_000_000


def decode_text(raw: bytes) -> str:
    """UTF-8, unless a BOM says UTF-16 (Windows tools, e.g. ransom notes, write that)."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8", "replace")


def zip_text(body: bytes) -> str:
    """The text of every file in a zip archive (feeds like ThreatFox export zipped CSV)."""
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            return "\n".join(
                decode_text(z.read(info)) for info in z.infolist()
                if not info.is_dir() and info.file_size <= MAX_ZIP_MEMBER_BYTES
            )
    except zipfile.BadZipFile as exc:
        raise SourceError(f"bad zip: {exc}") from exc


class UrlSource:
    def __init__(self, name: str, url: str, interval: timedelta = DAY):
        self.name, self.url, self.interval = name, url, interval

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        res = require_ok(await fetch_url(ctx, self.url))
        text = zip_text(res.body) if res.body.startswith(ZIP_MAGIC) else res.text()
        return candidates_from_text(text, self.name, self.url)


TEXT_SUFFIXES = (
    ".md", ".txt", ".yaml", ".yml", ".json", ".csv", ".html", ".htm", ".hta", ".log", ".rst", ".toml",
)
MAX_FILE_BYTES = 5_000_000


_P2P_NETWORK = re.compile(r"bitcoin|btc|lightning|monero|xmr|electrum|nostr", re.IGNORECASE)
_P2P_ROLE = re.compile(r"node|peer|relay|seed", re.IGNORECASE)


def is_node_list(repo: str) -> bool:
    """A repo named like a list of P2P network nodes (e.g. bitcoin-onion-nodes). Those
    onions don't serve HTTP, and one such list can hold ~18k addresses, so the repo
    scanners skip them; the index is for web onions."""
    return bool(_P2P_NETWORK.search(repo) and _P2P_ROLE.search(repo))


def github_blob(repo: str) -> str:
    return f"https://github.com/{repo}/blob/HEAD"


def scan_repo_tarball(body: bytes, ref_base: str) -> dict[str, str]:
    """Onion labels in a repo tarball's text files, each mapped to the first file's
    web URL (ref_base + the file's path inside the repo)."""
    found: dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:*") as tar:
        for member in tar:
            if (not member.isfile() or member.size > MAX_FILE_BYTES
                    or not member.name.lower().endswith(TEXT_SUFFIXES)):
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            text = decode_text(handle.read())
            path = member.name.split("/", 1)[-1]
            for lbl in extract_onions(text):
                found.setdefault(lbl, f"{ref_base}/{path}")
    return found


async def scan_archives(
    ctx: SeedContext, archives: dict[str, tuple[str, str]], *, max_bytes: int, concurrency: int,
) -> dict[str, str]:
    """Download and scan repo archives ({repo: (archive URL, ref base)}), at most
    `concurrency` at a time. A repo that fails to download or unpack is skipped."""
    sem = asyncio.Semaphore(concurrency)

    async def scan(url: str, ref_base: str) -> dict[str, str]:
        async with sem:
            res = await fetch_url(ctx, url, max_bytes=max_bytes)
        if res.error or res.status != 200:
            return {}
        try:
            return scan_repo_tarball(res.body, ref_base)
        except (tarfile.TarError, EOFError, OSError):
            return {}

    found: dict[str, str] = {}
    for scanned in await asyncio.gather(*(scan(url, ref) for url, ref in archives.values())):
        for lbl, ref in scanned.items():
            found.setdefault(lbl, ref)
    return found


class GithubRepoSource:
    def __init__(self, name: str, repo: str, interval: timedelta = DAY):
        self.name, self.repo, self.interval = name, repo, interval

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        url = f"https://api.github.com/repos/{self.repo}/tarball"
        res = require_ok(await fetch_url(ctx, url, max_bytes=100_000_000, headers=github_api_headers(ctx.settings)))
        found = scan_repo_tarball(res.body, github_blob(self.repo))
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]


GITHUB_SEARCH_QUERIES = (
    "onion links", "onion list", "onion sites", "onion directory",
    "darkweb links", "dark web directory", "deep web links", "tor hidden services",
)
GITHUB_TOPIC_QUERIES = ("topic:onion-links", "topic:darkweb-links", "topic:onion-sites", "topic:hidden-services")
# The search API allows 10 unauthenticated calls a minute (per exit IP, shared with
# whoever else uses it) or 30 with a token, so consecutive searches are spaced out.
SEARCH_PAUSE = 6.5
SEARCH_PAUSE_WITH_TOKEN = 2.1
SEARCH_PER_PAGE = 100


def github_api_headers(settings: Settings) -> dict[str, str] | None:
    """Auth for api.github.com calls when GITHUB_TOKEN is set, else anonymous."""
    if not settings.github_token:
        return None
    return {"Authorization": f"Bearer {settings.github_token}", "X-GitHub-Api-Version": "2022-11-28"}


class GithubSearchSource:
    """Onion-list repos found via GitHub repository search.

    By default only repos pushed in the last week (daily, so new lists are picked up
    quickly); with pushed_within=None and several pages it walks the whole backlog of
    dormant lists instead. Tarballs come from codeload.github.com, which isn't under the
    API's rate limit. A repo that fails to download or unpack is skipped.
    """
    MAX_REPO_BYTES = 40_000_000
    CONCURRENCY = 8

    def __init__(
        self, queries=GITHUB_SEARCH_QUERIES, exclude=frozenset(), interval: timedelta = DAY, *,
        name: str = "github-search", pushed_within: timedelta | None = timedelta(days=7),
        pages: int = 1, sort: str = "updated",
    ):
        self.queries, self.exclude, self.interval = tuple(queries), frozenset(exclude), interval
        self.name, self.pushed_within, self.pages, self.sort = name, pushed_within, pages, sort

    async def _search(self, ctx: SeedContext) -> list[str]:
        pushed = f" pushed:>={(date.today() - self.pushed_within).isoformat()}" if self.pushed_within else ""
        headers = github_api_headers(ctx.settings)
        pause = SEARCH_PAUSE_WITH_TOKEN if headers else SEARCH_PAUSE
        repos: dict[str, None] = {}
        calls = failures = 0
        last_error = None
        for query in self.queries:
            for page in range(1, self.pages + 1):
                if calls:
                    await asyncio.sleep(pause)
                calls += 1
                url = ("https://api.github.com/search/repositories?q="
                       f"{quote_plus(query + pushed)}&sort={self.sort}&per_page={SEARCH_PER_PAGE}&page={page}")
                res = await fetch_url(ctx, url, max_bytes=5_000_000, headers=headers)
                try:
                    items = json.loads(require_ok(res).text())["items"]
                except (SourceError, ValueError, KeyError) as exc:
                    failures, last_error = failures + 1, str(exc)
                    break
                for item in items:
                    repo = item.get("full_name")
                    if repo and repo not in self.exclude and not is_node_list(repo):
                        repos.setdefault(repo)
                if len(items) < SEARCH_PER_PAGE:
                    break
        if calls and failures == calls:
            raise SourceError(f"{self.name}: all {failures} searches failed ({last_error})")
        return list(repos)

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        archives = {
            repo: (f"https://codeload.github.com/{repo}/tar.gz/HEAD", github_blob(repo))
            for repo in await self._search(ctx)
        }
        found = await scan_archives(ctx, archives, max_bytes=self.MAX_REPO_BYTES, concurrency=self.CONCURRENCY)
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]


CODE_SEARCH_EXTENSIONS = ("txt", "md", "json", "csv", "yml", "html")
# Code search allows 10 calls a minute even with a token.
CODE_SEARCH_PAUSE = 6.5


class GithubCodeSearchSource:
    """Files anywhere on GitHub that mention onions, not just onion-list repos. Code
    search requires GITHUB_TOKEN and returns only snippets, so each hit's raw file is
    fetched (anonymously, from github.com/.../raw/...) and scanned in full."""
    name = "github-code"
    MAX_FILES = 1500
    CONCURRENCY = 8

    def __init__(self, extensions=CODE_SEARCH_EXTENSIONS, pages: int = 3, interval: timedelta = timedelta(days=7)):
        self.extensions, self.pages, self.interval = tuple(extensions), pages, interval

    async def _search(self, ctx: SeedContext) -> list[str]:
        headers = github_api_headers(ctx.settings)
        hits: dict[str, None] = {}
        calls = failures = 0
        last_error = None
        for ext in self.extensions:
            for page in range(1, self.pages + 1):
                if calls:
                    await asyncio.sleep(CODE_SEARCH_PAUSE)
                calls += 1
                url = ("https://api.github.com/search/code?q="
                       f"{quote_plus(f'onion extension:{ext}')}&per_page={SEARCH_PER_PAGE}&page={page}")
                res = await fetch_url(ctx, url, max_bytes=10_000_000, headers=headers)
                try:
                    items = json.loads(require_ok(res).text())["items"]
                except (SourceError, ValueError, KeyError) as exc:
                    failures, last_error = failures + 1, str(exc)
                    break
                for item in items:
                    if item.get("html_url") and not is_node_list(item.get("repository", {}).get("full_name", "")):
                        hits.setdefault(item["html_url"])
                if len(items) < SEARCH_PER_PAGE:
                    break
        if calls and failures == calls:
            raise SourceError(f"{self.name}: all {failures} searches failed ({last_error})")
        return list(hits)[: self.MAX_FILES]

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        sem = asyncio.Semaphore(self.CONCURRENCY)

        async def scan(i: int, html_url: str) -> tuple[str, set[str]]:
            async with sem:
                async with ctx.fetcher.session(f"seed:{self.name}:{i % self.CONCURRENCY}") as session:
                    res = await session.get(html_url.replace("/blob/", "/raw/", 1), allow_types=None,
                                            max_bytes=MAX_FILE_BYTES, same_host_only=False)
            if res.error or res.status != 200 or not res.body:
                return html_url, set()
            return html_url, extract_onions(decode_text(res.body))

        found: dict[str, str] = {}
        hits = await self._search(ctx)
        for ref, labels in await asyncio.gather(*(scan(i, url) for i, url in enumerate(hits))):
            for lbl in labels:
                found.setdefault(lbl, ref)
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]


class SearchEngineSource:
    def __init__(
        self, name: str, template: str, keywords: list[str], interval: timedelta = DAY,
        prime_url: str | None = None,
    ):
        self.name = f"search:{name}"
        self.template, self.keywords, self.interval = template, keywords, interval
        # Some engines (Ahmia) gate search behind a per-session hidden token handed out
        # on their front page's search form; without it every query "succeeds" with 0
        # results and nothing looks wrong (M1). When set, prime_url is fetched once per
        # harvest and its first hidden <input> is appended to every query that follows.
        self.prime_url = prime_url

    async def _prime(self, session) -> str:
        if self.prime_url is None:
            return ""
        res = await session.get(self.prime_url, allow_types=None, max_bytes=200_000, same_host_only=False)
        if res.error or res.status != 200:
            return ""
        inp = HTMLParser(res.text()).css_first("input[type=hidden]")
        if inp is None:
            return ""
        name, value = inp.attributes.get("name"), inp.attributes.get("value")
        return f"&{quote_plus(name)}={quote_plus(value)}" if name and value else ""

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        own = label_of(self.template.format(q="x"))
        found: dict[str, str] = {}
        failures = 0
        last_error: str | None = None
        async with ctx.fetcher.session(f"seed:{self.name}") as session:
            extra = await self._prime(session)
            for keyword in self.keywords:
                url = self.template.format(q=quote_plus(keyword)) + extra
                res = await session.get(url, allow_types=None, max_bytes=5_000_000, same_host_only=False)
                if res.error or res.status is None or res.status >= 400:
                    failures += 1
                    detail = res.error or f"status {res.status}"
                    if res.socks_error is not None:
                        detail = f"{detail} 0x{res.socks_error:02x}"
                    last_error = detail
                    continue
                for lbl in extract_onions(res.text()) - {own}:
                    found.setdefault(lbl, url)
        if self.keywords and failures == len(self.keywords):
            raise SourceError(f"{self.name}: all {failures} queries failed ({last_error})")
        if self.keywords and failures == 0 and not found:
            raise SourceError(f"{self.name}: all {len(self.keywords)} queries succeeded but found 0 onions")
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]


class ManualFilesSource:
    name = "manual-files"

    def __init__(self, directory: str, interval: timedelta = timedelta(minutes=10)):
        self.directory, self.interval = directory, interval

    async def harvest(self, ctx: SeedContext) -> list[Candidate]:
        root = Path(self.directory)
        if not root.is_dir():
            return []
        found: dict[str, str] = {}
        for path in sorted(root.glob("*.txt")):
            text = path.read_text("utf-8", errors="replace")
            labels = extract_onions(text)
            for line in text.splitlines():
                entry = parse_entry(line)
                if entry and entry[1] == "addr":
                    labels.add(entry[0])
            for lbl in labels:
                found.setdefault(lbl, f"file:{path.name}")
        return [Candidate(lbl, self.name, ref) for lbl, ref in sorted(found.items())]

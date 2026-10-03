import io
import json
import tarfile
import zipfile
from urllib.parse import urlsplit

import httpx
import pytest

from helpers import label, make_fetcher
from torsearch.config import Settings
from torsearch.onion import is_valid_v3, label_of
from torsearch.seeder.base import SeedContext, SourceError
from torsearch.seeder.forges import GiteaSearchSource, GitlabSearchSource
from torsearch.seeder.mastodon import MastodonTagSource
from torsearch.seeder.misp import MispFeedSource
from torsearch.seeder.catalog import SEARCH_ENGINES, default_sources
from torsearch.seeder.sources import (
    GithubCodeSearchSource, GithubRepoSource, GithubSearchSource, ManualFilesSource, SearchEngineSource, UrlSource,
    scan_repo_tarball,
)
import torsearch.seeder.sources as sources_mod
import torsearch.seeder.wayback as wayback_mod
from torsearch.seeder.wayback import WaybackGatewaySource

A, B, C = label(1), label(2), label(3)


def ctx(handler) -> SeedContext:
    return SeedContext(fetcher=make_fetcher(handler, max_bytes=50_000_000), settings=Settings())


async def test_url_source_extracts_onions_from_any_text():
    def handler(req):
        return httpx.Response(200, headers={"content-type": "application/json"},
                              content=f'{{"sites": ["http://{A}.onion", "{B}.onion/x"]}}'.encode())
    got = await UrlSource("list", "https://example.org/list.json").harvest(ctx(handler))
    assert [(c.label, c.source, c.ref) for c in got] == sorted(
        [(A, "list", "https://example.org/list.json"), (B, "list", "https://example.org/list.json")]
    )


async def test_url_source_scans_every_member_of_a_zip_export():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("full.csv", f'"2026-09-01","{A}.onion","domain"\n')
        z.writestr("extra.csv", f'"2026-09-02","http://{B}.onion/panel","url"\n')

    def handler(req):
        return httpx.Response(200, headers={"content-type": "application/zip"}, content=buf.getvalue())

    got = await UrlSource("feed", "https://example.org/export/csv/full/").harvest(ctx(handler))
    assert {(c.label, c.source) for c in got} == {(A, "feed"), (B, "feed")}


async def test_url_source_raises_on_http_error():
    with pytest.raises(SourceError):
        await UrlSource("list", "https://example.org/x").harvest(ctx(lambda req: httpx.Response(503)))


def tarball(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            raw = data if isinstance(data, bytes) else data.encode()
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


def test_scan_repo_tarball_reads_text_files_only():
    body = tarball({
        "repo-abc/README.md": f"see {A}.onion",
        "repo-abc/data/list.yaml": f"url: http://{B}.onion",
        "repo-abc/logo.png": f"{C}.onion",  # not a text suffix: ignored
    })
    assert scan_repo_tarball(body, "https://github.com/owner/repo/blob/HEAD") == {
        A: "https://github.com/owner/repo/blob/HEAD/README.md",
        B: "https://github.com/owner/repo/blob/HEAD/data/list.yaml",
    }


def test_scan_repo_tarball_reads_ransom_note_formats():
    # Ransom notes ship as .hta/.htm/.log files, and Windows notes are often UTF-16 with a BOM.
    body = tarball({
        "repo-abc/lockbit/README.hta": f"<p>chat: http://{A}.onion/</p>".encode("utf-16"),
        "repo-abc/akira/note.htm": f"{B}.onion",
        "repo-abc/misc/ransom.log": f"{C}.onion",
    })
    assert set(scan_repo_tarball(body, "https://example.org/o/r")) == {A, B, C}


async def test_github_repo_source_scans_text_files_in_tarball():
    body = tarball({"repo-abc/README.md": f"see {A}.onion", "repo-abc/data/list.yaml": f"url: http://{B}.onion"})

    def handler(req):
        assert req.url.host == "api.github.com" and req.url.path == "/repos/owner/repo/tarball"
        return httpx.Response(200, headers={"content-type": "application/x-gzip"}, content=body)

    got = await GithubRepoSource("repo", "owner/repo").harvest(ctx(handler))
    assert {c.label for c in got} == {A, B}
    assert all(c.source == "repo" and c.ref.startswith("https://github.com/owner/repo/") for c in got)


def search_json(*repos: str) -> httpx.Response:
    items = ",".join(f'{{"full_name": "{r}"}}' for r in repos)
    return httpx.Response(200, headers={"content-type": "application/json"},
                          content=f'{{"total_count": {len(repos)}, "items": [{items}]}}'.encode())


async def test_github_search_source_scans_recent_repos_once_and_skips_excluded(monkeypatch):
    monkeypatch.setattr(sources_mod, "SEARCH_PAUSE", 0)
    searches, downloads = [], []
    repos = {"o/one": f"{A}.onion", "o/two": f"http://{B}.onion/"}

    def handler(req):
        if req.url.host == "api.github.com":
            searches.append(req.url.params["q"])
            return search_json("o/one", "o/two", "o/known", "o/broken")
        assert req.url.host == "codeload.github.com"
        repo = req.url.path.removeprefix("/").removesuffix("/tar.gz/HEAD")
        downloads.append(repo)
        if repo not in repos:
            return httpx.Response(500)
        return httpx.Response(200, headers={"content-type": "application/x-gzip"},
                              content=tarball({"x-1/list.md": repos[repo]}))

    source = GithubSearchSource(queries=("onion links", "onion list"), exclude={"o/known"})
    got = await source.harvest(ctx(handler))
    assert len(searches) == 2 and all("pushed:>=" in q for q in searches)
    assert sorted(downloads) == ["o/broken", "o/one", "o/two"]
    assert {(c.label, c.source, c.ref) for c in got} == {
        (A, "github-search", "https://github.com/o/one/blob/HEAD/list.md"),
        (B, "github-search", "https://github.com/o/two/blob/HEAD/list.md"),
    }


async def test_repo_sources_skip_p2p_node_lists(monkeypatch):
    # Out of scope (web onions only): Bitcoin/Lightning/etc. node lists are onion services
    # that don't serve HTTP, and a single one can hold ~18k addresses.
    monkeypatch.setattr(sources_mod, "SEARCH_PAUSE", 0)
    downloads = []

    def handler(req):
        if req.url.host == "api.github.com":
            return search_json("emmanuelrosa/bitcoin-onion-nodes", "x/Lightning-Peer-List", "o/one")
        if req.url.path == "/api/v1/repos/search":
            return httpx.Response(200, json={"data": [
                {"full_name": "u/monero-seed-nodes", "default_branch": "main"},
                {"full_name": "u/links", "default_branch": "main"}]})
        downloads.append(req.url.path)
        return httpx.Response(200, headers={"content-type": "application/x-gzip"},
                              content=tarball({"x-1/l.md": f"{A}.onion"}))

    await GithubSearchSource(queries=("onion list",)).harvest(ctx(handler))
    await GiteaSearchSource("forge:codeberg", "https://codeberg.org", queries=("onion",)).harvest(ctx(handler))
    assert sorted(downloads) == ["/o/one/tar.gz/HEAD", "/u/links/archive/main.tar.gz"]


async def test_github_search_source_without_pushed_window_pages_until_a_short_page(monkeypatch):
    monkeypatch.setattr(sources_mod, "SEARCH_PAUSE", 0)
    searches = []

    def handler(req):
        if req.url.host == "api.github.com":
            p = req.url.params
            searches.append((p["q"], p["sort"], p["page"]))
            if p["page"] == "1":
                return search_json(*(f"o/full-{i}" for i in range(100)))
            return search_json("o/last")
        if req.url.path == "/o/last/tar.gz/HEAD":
            return httpx.Response(200, headers={"content-type": "application/x-gzip"},
                                  content=tarball({"x-1/links.md": f"{A}.onion"}))
        return httpx.Response(404)

    source = GithubSearchSource(name="github-search-all", queries=("topic:onion-links",),
                                pushed_within=None, pages=3, sort="stars")
    got = await source.harvest(ctx(handler))
    assert searches == [("topic:onion-links", "stars", "1"), ("topic:onion-links", "stars", "2")]
    assert [(c.label, c.source) for c in got] == [(A, "github-search-all")]


async def test_gitea_search_source_scans_matching_non_empty_repos():
    searched = []

    def handler(req):
        assert req.url.host == "codeberg.org"
        if req.url.path == "/api/v1/repos/search":
            searched.append(req.url.params["q"])
            return httpx.Response(200, headers={"content-type": "application/json"}, content=(
                '{"ok": true, "data": [{"full_name": "u/links", "default_branch": "main", "empty": false},'
                ' {"full_name": "u/empty", "default_branch": "main", "empty": true}]}'
            ).encode())
        assert req.url.path == "/u/links/archive/main.tar.gz"
        return httpx.Response(200, headers={"content-type": "application/gzip"},
                              content=tarball({"links/README.md": f"{A}.onion"}))

    got = await GiteaSearchSource("forge:codeberg", "https://codeberg.org", queries=("onion", "darkweb")).harvest(
        ctx(handler))
    assert searched == ["onion", "darkweb"]
    assert [(c.label, c.source, c.ref) for c in got] == [
        (A, "forge:codeberg", "https://codeberg.org/u/links/src/branch/main/README.md"),
    ]


async def test_gitlab_search_source_scans_projects_with_a_default_branch():
    def handler(req):
        assert req.url.host == "gitlab.com"
        if req.url.path == "/api/v4/projects":
            assert req.url.params["search"] == "onion"
            return httpx.Response(200, headers={"content-type": "application/json"}, content=(
                '[{"id": 7, "path_with_namespace": "g/dir", "default_branch": "master"},'
                ' {"id": 8, "path_with_namespace": "g/bare", "default_branch": null}]'
            ).encode())
        assert req.url.path == "/api/v4/projects/7/repository/archive.tar.gz"
        return httpx.Response(200, headers={"content-type": "application/gzip"},
                              content=tarball({"dir-master-abc/list.txt": f"http://{B}.onion/"}))

    got = await GitlabSearchSource("forge:gitlab", "https://gitlab.com", queries=("onion",)).harvest(ctx(handler))
    assert [(c.label, c.source, c.ref) for c in got] == [
        (B, "forge:gitlab", "https://gitlab.com/g/dir/-/blob/master/list.txt"),
    ]


async def test_forge_search_source_pages_through_every_match(monkeypatch):
    monkeypatch.setattr(GitlabSearchSource, "PAGE_SIZE", 2)
    pages = []

    def handler(req):
        if req.url.path == "/api/v4/projects":
            assert req.url.params["per_page"] == "2"
            page = int(req.url.params["page"])
            pages.append(page)
            ids = {1: (1, 2), 2: (3, 4), 3: (5,)}[page]
            return httpx.Response(200, json=[
                {"id": i, "path_with_namespace": f"g/p{i}", "default_branch": "main"} for i in ids])
        pid = req.url.path.split("/")[4]
        return httpx.Response(200, headers={"content-type": "application/gzip"},
                              content=tarball({"p-main/l.txt": f"{label(10 + int(pid))}.onion"}))

    got = await GitlabSearchSource("forge:gitlab", "https://gitlab.com", queries=("onion",)).harvest(ctx(handler))
    assert pages == [1, 2, 3]
    assert {c.label for c in got} == {label(11), label(12), label(13), label(14), label(15)}


async def test_forge_search_source_raises_when_every_search_fails():
    with pytest.raises(SourceError, match="503"):
        await GiteaSearchSource("forge:x", "https://codeberg.org", queries=("a", "b")).harvest(
            ctx(lambda req: httpx.Response(503)))


def statuses(*items: tuple[str, str]) -> httpx.Response:
    body = json.dumps([{"id": sid, "url": f"https://social.example/@a/{sid}", "content": f"<p>{text}</p>"}
                       for sid, text in items])
    return httpx.Response(200, headers={"content-type": "application/json"}, content=body.encode())


async def test_mastodon_source_pages_each_tag_and_tolerates_a_failing_tag():
    calls = []

    def handler(req):
        tag = req.url.path.rsplit("/", 1)[-1]
        calls.append((tag, req.url.params.get("max_id")))
        if tag == "tor":
            return httpx.Response(422, json={"error": "This method requires an authenticated user"})
        if "max_id" not in req.url.params:
            return statuses(*((str(100 - i), "no onion here") for i in range(39)), ("61", f"mirror {A}.onion"))
        return statuses(("60", f"new: http://{B}.onion/"))

    src = MastodonTagSource(instance="social.example", tags=("onion", "tor"), pages=5)
    got = await src.harvest(ctx(handler))
    assert calls == [("onion", None), ("onion", "61"), ("tor", None)]
    assert [(c.label, c.source, c.ref) for c in got] == sorted([
        (A, "mastodon", "https://social.example/@a/61"), (B, "mastodon", "https://social.example/@a/60"),
    ])


async def test_mastodon_source_raises_when_every_tag_fails():
    with pytest.raises(SourceError, match="422"):
        await MastodonTagSource(instance="social.example", tags=("a", "b")).harvest(
            ctx(lambda req: httpx.Response(422, json={"error": "login required"})))


FEED = "https://feed.example/osint/"


async def test_misp_feed_source_scans_each_manifest_event_and_skips_failures():
    def handler(req):
        path = req.url.path.removeprefix("/osint/")
        if path == "manifest.json":
            return httpx.Response(200, json={"uuid-1": {"info": "leak site"}, "uuid-2": {"info": "gone"}})
        if path == "uuid-1.json":
            return httpx.Response(200, json={"Event": {"Attribute": [{"type": "url", "value": f"http://{A}.onion/"}]}})
        return httpx.Response(500)

    got = await MispFeedSource("misp:test", FEED).harvest(ctx(handler))
    assert [(c.label, c.source, c.ref) for c in got] == [(A, "misp:test", f"{FEED}uuid-1.json")]


async def test_misp_feed_source_raises_without_a_manifest_or_when_every_event_fails():
    with pytest.raises(SourceError):
        await MispFeedSource("misp:test", FEED).harvest(ctx(lambda req: httpx.Response(404)))

    def events_fail(req):
        if req.url.path.endswith("manifest.json"):
            return httpx.Response(200, json={"uuid-1": {}, "uuid-2": {}})
        return httpx.Response(503)

    with pytest.raises(SourceError, match="2 events"):
        await MispFeedSource("misp:test", FEED).harvest(ctx(events_fail))


def token_ctx(handler) -> SeedContext:
    return SeedContext(fetcher=make_fetcher(handler, max_bytes=50_000_000), settings=Settings(github_token="tok"))


async def test_github_token_is_sent_to_the_api_but_not_to_archive_hosts(monkeypatch):
    monkeypatch.setattr(sources_mod, "SEARCH_PAUSE_WITH_TOKEN", 0)
    auth = []

    def handler(req):
        auth.append((req.url.host, req.headers.get("authorization")))
        if req.url.path == "/repos/o/fixed/tarball":
            return httpx.Response(302, headers={"location": "https://codeload.github.com/o/fixed/legacy.tar.gz/HEAD"})
        if req.url.host == "api.github.com":
            return search_json("o/found")
        return httpx.Response(200, headers={"content-type": "application/x-gzip"},
                              content=tarball({"x-1/l.md": f"{A}.onion"}))

    await GithubRepoSource("fixed", "o/fixed").harvest(token_ctx(handler))
    await GithubSearchSource(queries=("onion list",)).harvest(token_ctx(handler))
    assert sorted(set(auth)) == [
        ("api.github.com", "Bearer tok"), ("codeload.github.com", None),
    ]


async def test_github_code_search_scans_each_hit_raw_file(monkeypatch):
    monkeypatch.setattr(sources_mod, "CODE_SEARCH_PAUSE", 0)
    searched, raw = [], []
    hit = "https://github.com/o/r/blob/abc123/docs/mirrors.txt"

    def handler(req):
        if req.url.host == "api.github.com":
            assert req.url.path == "/search/code" and req.headers["authorization"] == "Bearer tok"
            searched.append(req.url.params["q"])
            return httpx.Response(200, json={"items": [{"html_url": hit}]})
        if req.url.host == "github.com":
            raw.append(req.url.path)
            return httpx.Response(302, headers={"location": "https://raw.githubusercontent.com/o/r/abc123/docs/mirrors.txt"})
        return httpx.Response(200, headers={"content-type": "text/plain"}, content=f"{A}.onion".encode())

    got = await GithubCodeSearchSource(extensions=("txt", "md")).harvest(token_ctx(handler))
    assert searched == ["onion extension:txt", "onion extension:md"]
    assert raw == ["/o/r/raw/abc123/docs/mirrors.txt"]
    assert [(c.label, c.source, c.ref) for c in got] == [(A, "github-code", hit)]


def test_github_code_search_is_only_scheduled_with_a_token():
    assert "github-code" not in {s.name for s in default_sources(Settings(seed_keywords="x"))}
    assert "github-code" in {s.name for s in default_sources(Settings(seed_keywords="x", github_token="tok"))}


async def test_github_search_source_raises_when_every_search_fails(monkeypatch):
    monkeypatch.setattr(sources_mod, "SEARCH_PAUSE", 0)
    with pytest.raises(SourceError, match="403"):
        await GithubSearchSource(queries=("a", "b")).harvest(ctx(lambda req: httpx.Response(403)))


async def test_wayback_source_harvests_gateway_hosts_and_tolerates_one_failure(monkeypatch):
    monkeypatch.setattr(wayback_mod, "PAUSE_SECONDS", 0)
    monkeypatch.setattr(wayback_mod, "RETRY_PAUSE_SECONDS", 0)

    def handler(req):
        gw = req.url.params["url"]
        if gw == "onion.city":
            return httpx.Response(429)
        return httpx.Response(200, headers={"content-type": "text/plain"},
                              content=f"http://{A}.{gw}/x\nhttps://www.{B}.{gw}/\n".encode())

    got = await WaybackGatewaySource(("onion.ly", "onion.city")).harvest(ctx(handler))
    assert {c.label for c in got} == {A, B}
    assert all(c.source == "wayback-tor2web" and "url=onion.ly" in c.ref for c in got)


async def test_wayback_source_retries_a_gateway_that_fails_transiently(monkeypatch):
    monkeypatch.setattr(wayback_mod, "PAUSE_SECONDS", 0)
    monkeypatch.setattr(wayback_mod, "RETRY_PAUSE_SECONDS", 0)
    calls = []

    def handler(req):
        calls.append(req.url.params["url"])
        if len(calls) < 3:
            return httpx.Response(429)
        return httpx.Response(200, headers={"content-type": "text/plain"}, content=f"http://{A}.onion.ly/".encode())

    got = await WaybackGatewaySource(("onion.ly",)).harvest(ctx(handler))
    assert calls == ["onion.ly"] * 3
    assert {c.label for c in got} == {A}


async def test_wayback_source_raises_when_every_gateway_fails(monkeypatch):
    monkeypatch.setattr(wayback_mod, "PAUSE_SECONDS", 0)
    monkeypatch.setattr(wayback_mod, "RETRY_PAUSE_SECONDS", 0)
    with pytest.raises(SourceError):
        await WaybackGatewaySource(("onion.ly", "onion.ws")).harvest(ctx(lambda req: httpx.Response(503)))


async def test_search_engine_source_queries_each_keyword_and_excludes_itself():
    queries = []

    def handler(req):
        queries.append(req.url.params["q"])
        return httpx.Response(200, headers={"content-type": "text/html"},
                              content=f"<a href='http://{A}.onion/'>self</a> {B}.onion {C}.onion".encode())

    src = SearchEngineSource("eng", f"http://{A}.onion/search?q={{q}}", ["red team", "leaks"])
    got = await src.harvest(ctx(handler))
    assert src.name == "search:eng"
    assert queries == ["red team", "leaks"]
    assert {c.label for c in got} == {B, C}
    assert all(c.source == "search:eng" for c in got)


async def test_search_engine_source_raises_when_every_query_fails():
    def handler(req):
        raise httpx.ConnectTimeout("down")
    with pytest.raises(SourceError):
        await SearchEngineSource("eng", f"http://{A}.onion/?q={{q}}", ["x"]).harvest(ctx(handler))


async def test_search_engine_source_error_includes_underlying_error(monkeypatch):
    # M1: when every query fails, the SourceError should carry the last underlying
    # error (e.g. a SOCKS code), not just a bare count - that's the only way to tell
    # "the engine is down" from "Ahmia silently wants a token" from the seed_runs table.
    from python_socks import ProxyError

    def handler(req):
        raise ProxyError("boom", error_code=0xF0)

    with pytest.raises(SourceError, match="socks") as exc_info:
        await SearchEngineSource("eng", f"http://{A}.onion/?q={{q}}", ["x", "y"]).harvest(ctx(handler))
    assert "f0" in str(exc_info.value).lower()


async def test_search_engine_source_raises_when_all_queries_succeed_with_zero_onions():
    # M1: Ahmia's actual failure mode - every query returns 200 with no onion
    # addresses in it (the landing page, because the session lacks its token) - must
    # not look like a normal empty result; it has to surface in seed_runs.
    def handler(req):
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<title>no results</title>")

    with pytest.raises(SourceError, match="0 onions"):
        await SearchEngineSource("eng", f"http://{A}.onion/search?q={{q}}", ["x", "y"]).harvest(ctx(handler))


async def test_search_engine_source_primes_session_and_appends_hidden_token():
    # M1: Ahmia gates its search behind a per-session hidden token taken from its
    # front page's search form; without it every query "succeeds" with 0 results.
    TOKEN_NAME, TOKEN_VALUE = "007537", "b04128"
    seen_tokens = []

    def handler(req):
        if req.url.path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, content=(
                f'<form><input type="hidden" name="{TOKEN_NAME}" value="{TOKEN_VALUE}">'
                f'<input type="text" name="q"></form>'
            ).encode())
        seen_tokens.append(req.url.params.get(TOKEN_NAME))
        if req.url.params.get(TOKEN_NAME) != TOKEN_VALUE:
            return httpx.Response(200, headers={"content-type": "text/html"}, content=b"<title>landing</title>")
        return httpx.Response(200, headers={"content-type": "text/html"}, content=f"{B}.onion".encode())

    src = SearchEngineSource(
        "eng", f"http://{A}.onion/search?q={{q}}", ["red team"], prime_url=f"http://{A}.onion/",
    )
    got = await src.harvest(ctx(handler))
    assert {c.label for c in got} == {B}
    assert seen_tokens == [TOKEN_VALUE]


async def test_manual_files_source_reads_bare_labels_and_free_text(tmp_path):
    (tmp_path / "a.txt").write_text(f"# comment\n{A}\nhttp://{B}.onion/page\n")
    (tmp_path / "b.txt").write_text(f"random text mentioning {C}.onion here")
    (tmp_path / "ignored.csv").write_text(f"{label(9)}")
    got = await ManualFilesSource(str(tmp_path)).harvest(ctx(lambda req: httpx.Response(500)))
    assert {c.label for c in got} == {A, B, C}
    assert await ManualFilesSource(str(tmp_path / "missing")).harvest(ctx(lambda r: httpx.Response(500))) == []


def test_catalog_search_engines_use_valid_v3_onions():
    # If this fails for an engine, remove that entry from SEARCH_ENGINES; do not guess an address.
    for name, template in SEARCH_ENGINES:
        assert label_of(template.format(q="x")) is not None, name


def test_default_sources_primes_only_ahmia():
    # M1: only Ahmia needs the per-session hidden-token priming step.
    sources = {s.name: s for s in default_sources(Settings(seed_keywords="x"))}
    assert sources["search:ahmia"].prime_url is not None
    assert sources["search:torch"].prime_url is None
    assert sources["search:tor66"].prime_url is None
    assert sources["search:onionland"].prime_url is None


def test_default_sources_have_unique_names_and_include_extra_urls():
    settings = Settings(seed_urls="https://example.org/a.txt, https://example.org/b.txt", seed_keywords="x")
    names = [s.name for s in default_sources(settings)]
    assert len(names) == len(set(names))
    assert "url:example.org/a.txt" in names and "url:example.org/b.txt" in names
    assert "manual-files" in names and "real-world-onion-sites" in names
    assert {"github-search", "github-search-all", "wayback-tor2web", "daunt", "threatfox", "ransomware-notes",
            "forge:codeberg", "forge:gitlab", "mastodon", "misp:circl"} <= set(names)
    assert "search:haystak" not in names


def test_real_world_onion_sites_is_scanned_as_a_whole_repo():
    sources = {s.name: s for s in default_sources(Settings(seed_keywords="x"))}
    assert isinstance(sources["real-world-onion-sites"], GithubRepoSource)
    assert "alecmuffett/real-world-onion-sites" in sources["github-search"].exclude
    assert "alecmuffett/real-world-onion-sites" in sources["github-search-all"].exclude

"""Built-in discovery sources. Every fetch goes through Tor (clearnet via exits)."""
from datetime import timedelta
from urllib.parse import urlsplit

from torsearch.config import Settings, split_csv
from torsearch.onion import label_of, root_url
from torsearch.seeder.forges import GiteaSearchSource, GitlabSearchSource
from torsearch.seeder.mastodon import MastodonTagSource
from torsearch.seeder.misp import MispFeedSource
from torsearch.seeder.onion_location import OnionLocationSource
from torsearch.seeder.sources import (
    GITHUB_SEARCH_QUERIES, GITHUB_TOPIC_QUERIES, GithubCodeSearchSource, GithubRepoSource, GithubSearchSource,
    ManualFilesSource, SearchEngineSource, UrlSource,
)
from torsearch.seeder.wayback import WaybackGatewaySource

# Plain pages/APIs whose text contains onion addresses.
URL_SOURCES = (
    ("torproject-onions", "https://onion.torproject.org/"),
    ("securedrop-directory", "https://securedrop.org/api/v1/directory/"),
    ("ahmia-onions", "https://ahmia.fi/onions/"),
    ("ransomware.live", "https://api.ransomware.live/v2/groups"),
    ("ransomwatch", "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/groups.json"),
    ("daunt", "https://daunt.link/"),
    # abuse.ch ThreatFox IOC export (zipped CSV): Tor C2s, panels and leak sites.
    ("threatfox", "https://threatfox.abuse.ch/export/csv/full/"),
)

# Whole repositories scanned for onion addresses (threat-intel curated lists).
GITHUB_REPOS = (
    ("real-world-onion-sites", "alecmuffett/real-world-onion-sites"),
    ("oniontree", "onionltd/oniontree"),
    ("deepdarkcti", "fastfire/deepdarkCTI"),
    # Collected ransom notes: per-victim negotiation portals that leak sites never link to.
    ("ransomware-notes", "threatlabz/ransomware_notes"),
)

# Onion search engines queried with SEED_KEYWORDS; result pages are harvested for addresses.
SEARCH_ENGINES = (
    ("ahmia", "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={q}"),
    ("torch", "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/cgi-bin/omega/omega?P={q}"),
    ("tor66", "http://tor66sewebgixwhcqfnp5inzp5x5uohhdy3kvtnyfxc2e5mxiuh34iid.onion/search?q={q}"),
    ("onionland", "http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion/search?q={q}"),
)

# Ahmia gates search behind a per-session hidden token from its front page's search
# form (M1); prime SearchEngineSource with it. Other engines need no priming.
SEARCH_ENGINE_PRIME_NAMES = frozenset({"ahmia"})


def default_sources(settings: Settings) -> list:
    keywords = split_csv(settings.seed_keywords)
    sources: list = [UrlSource(name, url) for name, url in URL_SOURCES]
    sources += [GithubRepoSource(name, repo) for name, repo in GITHUB_REPOS]
    fixed_repos = {repo for _, repo in GITHUB_REPOS}
    sources.append(GithubSearchSource(exclude=fixed_repos))
    # Weekly pass over dormant list repos the daily one-week window never reaches.
    sources.append(GithubSearchSource(
        GITHUB_SEARCH_QUERIES + GITHUB_TOPIC_QUERIES, fixed_repos, timedelta(days=7),
        name="github-search-all", pushed_within=None, pages=3, sort="stars",
    ))
    if settings.github_token:
        sources.append(GithubCodeSearchSource())
    sources.append(GiteaSearchSource("forge:codeberg", "https://codeberg.org"))
    sources.append(GitlabSearchSource("forge:gitlab", "https://gitlab.com"))
    sources.append(MastodonTagSource())
    sources.append(MispFeedSource("misp:circl", "https://www.circl.lu/doc/misp/feed-osint/"))
    for name, template in SEARCH_ENGINES:
        prime_url = root_url(label_of(template.format(q="x"))) if name in SEARCH_ENGINE_PRIME_NAMES else None
        sources.append(SearchEngineSource(name, template, keywords, prime_url=prime_url))
    for url in split_csv(settings.seed_urls):
        parts = urlsplit(url)
        sources.append(UrlSource(f"url:{parts.hostname}{parts.path}", url))
    sources.append(ManualFilesSource(settings.seeds_dir))
    sources.append(OnionLocationSource(settings.tranco_top_n))
    sources.append(WaybackGatewaySource())
    return sources

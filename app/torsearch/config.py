from pydantic_settings import BaseSettings, SettingsConfigDict


def split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    database_url: str = "postgresql://torsearch:torsearch@postgres:5432/torsearch"
    tor_instances: str = "tor1:9050,tor2:9050,tor3:9050"
    crawler_concurrency: int = 40
    probe_concurrency: int = 60
    max_pages_per_onion: int = 50
    max_depth: int = 3
    max_page_bytes: int = 2_000_000
    store_raw_html: bool = True
    fetch_timeout: float = 45.0
    probe_timeout: float = 30.0
    politeness_delay: float = 1.5
    hub_threshold: int = 20
    tranco_top_n: int = 20_000
    seed_keywords: str = "forum,market,leak,ransomware,wiki,directory,news,bitcoin,hacking,paste,carding,exploit"
    seed_urls: str = ""
    seeds_dir: str = "/seeds"
    # Optional: a GitHub token (no scopes needed) raises the search API's rate limits and
    # enables the github-code source (code search requires authentication).
    github_token: str = ""
    blocklist_sources: str = ""
    probe_retention_days: int = 90
    screenshot_concurrency: int = 2
    screenshot_timeout: float = 90.0
    user_agent: str = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
    # I5: hosts the web UI answers to (TrustedHostMiddleware). "test" is the ASGI test
    # client's Host (base_url="http://test"); override for a real deployment.
    allowed_hosts: str = "127.0.0.1,localhost,test"


def get_settings() -> Settings:
    return Settings()

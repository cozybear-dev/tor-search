from torsearch.config import Settings, split_csv


def test_split_csv_trims_and_drops_empty():
    assert split_csv(" a, b ,,c ") == ["a", "b", "c"]
    assert split_csv("") == []


def test_settings_read_environment(monkeypatch):
    monkeypatch.setenv("MAX_PAGES_PER_ONION", "7")
    monkeypatch.setenv("STORE_RAW_HTML", "false")
    s = Settings()
    assert s.max_pages_per_onion == 7
    assert s.store_raw_html is False
    assert s.blocklist_sources == ""

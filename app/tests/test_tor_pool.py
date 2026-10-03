import pytest

from torsearch.tor_pool import TorEndpoint, TorPool


def make_pool(now):
    return TorPool([TorEndpoint(n, n, 9050) for n in ("t1", "t2", "t3")], clock=lambda: now[0])


def test_from_setting_parses_hosts_and_ports():
    pool = TorPool.from_setting("tor1:9050, tor2:9051,tor3")
    assert [(e.name, e.host, e.port) for e in pool.endpoints] == [
        ("tor1", "tor1", 9050), ("tor2", "tor2", 9051), ("tor3", "tor3", 9050)
    ]
    with pytest.raises(ValueError):
        TorPool.from_setting(" , ")


def test_pick_is_consistent_per_key_and_honours_exclude():
    pool = make_pool([0.0])
    first = pool.pick("some-onion")
    assert all(pool.pick("some-onion") is first for _ in range(5))
    other = pool.pick("some-onion", exclude=frozenset({first.name}))
    assert other.name != first.name
    assert {pool.pick(f"k{i}").name for i in range(100)} == {"t1", "t2", "t3"}


def test_failing_endpoint_cools_down_then_recovers():
    now = [0.0]
    pool = make_pool(now)
    bad = pool.endpoints[0]
    for _ in range(TorPool.FAILURE_LIMIT):
        pool.report(bad, tor_ok=False)
    assert all(pool.pick(f"k{i}").name != bad.name for i in range(100))
    now[0] = TorPool.COOLDOWN + 1
    assert any(pool.pick(f"k{i}").name == bad.name for i in range(100))


def test_success_resets_failure_count():
    pool = make_pool([0.0])
    ep = pool.endpoints[0]
    for _ in range(TorPool.FAILURE_LIMIT - 1):
        pool.report(ep, tor_ok=False)
    pool.report(ep, tor_ok=True)
    pool.report(ep, tor_ok=False)
    assert ep.consecutive_failures == 1 and ep.cooldown_until == 0.0


def test_proxy_url_has_stable_isolation_username():
    ep = TorEndpoint("tor1", "tor1", 9050)
    url = TorPool.proxy_url(ep, "abc")
    assert url.startswith("socks5://") and url.endswith(":x@tor1:9050")
    assert url == TorPool.proxy_url(ep, "abc") != TorPool.proxy_url(ep, "abd")

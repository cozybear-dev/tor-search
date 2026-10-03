from torsearch.cache import ExpiringLRU


def test_expiring_lru_drops_expired_and_least_recently_used():
    now = [0.0]
    cache = ExpiringLRU(maxsize=2, ttl=10, clock=lambda: now[0])
    cache.put("a", 1)
    cache.put("b", 2)
    assert cache.get("a") == 1  # a is now more recently used than b
    cache.put("c", 3)
    assert cache.get("b") is None and cache.get("a") == 1 and cache.get("c") == 3
    now[0] = 10
    assert cache.get("a") is None and cache.get("c") is None

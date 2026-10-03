import math


def reliability(
    uptime_ratio: float | None, source_count: int, age_days: float, days_since_up: float | None
) -> float:
    """0..1 score: 45% 30-day uptime, 20% independent sources, 10% age, 25% recency of last up."""
    u = min(1.0, max(0.0, uptime_ratio)) if uptime_ratio is not None else 0.0
    s = min(1.0, math.log2(1 + max(0, source_count)) / 4)  # 15+ sources -> 1.0
    a = min(1.0, max(0.0, age_days) / 30)
    r = 0.0 if days_since_up is None else math.exp(-max(0.0, days_since_up) / 7)
    return round(0.45 * u + 0.20 * s + 0.10 * a + 0.25 * r, 4)

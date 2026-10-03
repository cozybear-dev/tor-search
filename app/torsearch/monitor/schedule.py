from datetime import datetime, timedelta

DEAD_AFTER = timedelta(days=30)


def next_probe_delay(status: str, down_since: datetime | None, now: datetime) -> timedelta:
    if status in ("up", "unknown") or down_since is None:
        return timedelta(hours=2)
    down_for = now - down_since
    if down_for < timedelta(days=1):
        return timedelta(hours=2)
    if down_for < timedelta(days=7):
        return timedelta(hours=12)
    if down_for < DEAD_AFTER:
        return timedelta(days=1)
    return timedelta(days=7)


def next_status(
    prev_status: str, down_since: datetime | None, ok: bool, now: datetime
) -> tuple[str, datetime | None]:
    if ok:
        return "up", None
    since = down_since or now
    return ("dead" if now - since >= DEAD_AFTER else "down"), since

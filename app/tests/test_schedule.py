from datetime import datetime, timedelta, timezone

import pytest

from torsearch.monitor.schedule import next_probe_delay, next_status

NOW = datetime(2026, 9, 23, 12, tzinfo=timezone.utc)
H = timedelta(hours=1)
D = timedelta(days=1)


@pytest.mark.parametrize(
    "status,down_for,expected",
    [
        ("unknown", None, 2 * H),
        ("up", None, 2 * H),
        ("down", 3 * H, 2 * H),
        ("down", 2 * D, 12 * H),
        ("down", 10 * D, D),
        ("dead", 40 * D, 7 * D),
    ],
)
def test_next_probe_delay(status, down_for, expected):
    down_since = None if down_for is None else NOW - down_for
    assert next_probe_delay(status, down_since, NOW) == expected


def test_success_marks_up_and_clears_down_since():
    assert next_status("down", NOW - 3 * D, True, NOW) == ("up", None)


def test_first_failure_starts_down_clock():
    assert next_status("up", None, False, NOW) == ("down", NOW)
    assert next_status("unknown", None, False, NOW) == ("down", NOW)


def test_failure_keeps_original_down_since_and_goes_dead_after_30_days():
    since = NOW - 5 * D
    assert next_status("down", since, False, NOW) == ("down", since)
    old = NOW - 30 * D
    assert next_status("down", old, False, NOW) == ("dead", old)

from torsearch.scoring import reliability


def test_perfect_onion_scores_one():
    assert reliability(1.0, 15, 30, 0) == 1.0


def test_never_seen_up_new_single_source_scores_low():
    assert reliability(None, 1, 0, None) == 0.05


def test_score_is_monotonic_in_each_input():
    base = reliability(0.5, 2, 10, 2)
    assert reliability(0.9, 2, 10, 2) > base
    assert reliability(0.5, 8, 10, 2) > base
    assert reliability(0.5, 2, 25, 2) > base
    assert reliability(0.5, 2, 10, 0) > base


def test_score_clamps_negative_and_huge_inputs():
    assert 0.0 <= reliability(0.0, -3, -5, -1) <= 1.0
    assert reliability(1.0, 10_000, 10_000, 0) == 1.0

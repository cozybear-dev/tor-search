from helpers import label, reach
from torsearch.hashing import EMPTY_PAGE_HASH

A, B, C, D = label(1), label(2), label(3), label(4)
SIM = 0x0123_4567_89AB_CDEF


async def test_first_reach_of_a_unique_site_is_new(db):
    a = await reach(db, A, "hash-a", SIM)
    assert a["first_reached_at"] is not None and a["mirror_of"] is None


async def test_identical_or_near_duplicate_front_page_points_at_the_earlier_onion(db):
    a = await reach(db, A, "hash-a", SIM)
    same = await reach(db, B, "hash-a", SIM ^ (0xFFFF << 40))
    near = await reach(db, C, "hash-c", SIM ^ 0b111)
    far = await reach(db, D, "hash-d", SIM ^ (0x7F << 8))
    assert same["mirror_of"] == a["id"] and near["mirror_of"] == a["id"]
    assert far["mirror_of"] is None  # 7 differing bits, over NEAR_DUP_DISTANCE


async def test_empty_front_pages_never_match(db):
    await reach(db, A, EMPTY_PAGE_HASH, 0)
    assert (await reach(db, B, EMPTY_PAGE_HASH, 0))["mirror_of"] is None


async def test_only_the_first_reach_is_recorded(db):
    a = await reach(db, A, "hash-a", SIM)
    await reach(db, B, "hash-b", SIM ^ (0xFFFF << 40))
    again = await reach(db, A, "hash-b", SIM ^ (0xFFFF << 40))
    assert again["first_reached_at"] == a["first_reached_at"] and again["mirror_of"] is None


async def test_mirror_of_a_mirror_points_at_the_first_onion_of_its_cluster(db):
    a = await reach(db, A, "hash-a", SIM)
    b = await reach(db, B, "hash-b", SIM ^ 0b111)  # near A
    c = await reach(db, C, "hash-b", SIM ^ (0xFFFF << 20))  # same page as B, far from A
    assert b["mirror_of"] == a["id"] and c["mirror_of"] == a["id"]

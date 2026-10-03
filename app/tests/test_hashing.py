from torsearch.hashing import NEAR_DUP_DISTANCE, content_hash, favicon_hash, hamming, simhash64

DOC = " ".join(f"word{(i * 7919) % 1000}" for i in range(300))


def test_content_hash_is_stable_sha256_hex():
    assert content_hash("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_simhash_is_deterministic_signed_64bit():
    h = simhash64(DOC)
    assert h == simhash64(DOC)
    assert -(2**63) <= h < 2**63
    assert simhash64("") == 0


def test_simhash_near_duplicates_are_close_and_unrelated_are_far():
    near = DOC.replace("word0 ", "changed ", 1)
    other = " ".join(f"other{(i * 104729) % 997}" for i in range(300))
    assert hamming(simhash64(DOC), simhash64(near)) < 12
    assert hamming(simhash64(DOC), simhash64(other)) > 16


def test_hamming_handles_signed_values():
    assert hamming(-1, 0) == 64
    assert hamming(5, 5) == 0


def test_favicon_hash_is_signed_32bit_and_deterministic():
    h = favicon_hash(b"\x00\x01\x02")
    assert h == favicon_hash(b"\x00\x01\x02")
    assert -(2**31) <= h < 2**31


def test_near_dup_distance_constant():
    assert NEAR_DUP_DISTANCE == 6

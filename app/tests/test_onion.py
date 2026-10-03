import pytest

from helpers import label
from torsearch.onion import (
    encode_v3, extract_onions, is_valid_v3, label_of, normalize_url, onion_host, root_url,
)

A = label(1)
B = label(2)


def test_encode_v3_is_56_lowercase_chars_ending_in_d():
    assert len(A) == 56 and A == A.lower()
    assert A.endswith("d")  # low 5 bits of version byte 0x03
    assert is_valid_v3(A) and is_valid_v3(B)


def test_encode_v3_rejects_wrong_key_length():
    with pytest.raises(ValueError):
        encode_v3(b"short")


def test_checksum_mismatch_is_rejected():
    mutated = ("a" if A[0] != "a" else "b") + A[1:]
    assert not is_valid_v3(mutated)


def test_rejects_v2_wrong_length_and_bad_alphabet():
    assert not is_valid_v3("expyuzz4wqqyqhjn")      # v2
    assert not is_valid_v3(A + "a")
    assert not is_valid_v3("1" * 56)                  # '1' is not base32


def test_extract_onions_handles_case_subdomains_and_rejects_fakes():
    text = (
        f"visit http://{A.upper()}.onion/x or www.{B}.onion; "
        f"fake {A[:-1]}e.onion and {'a' * 57}.onion"
    )
    assert extract_onions(text) == {A, B}


def test_onion_host_and_label_of():
    assert onion_host(f"www.{A}.onion") == A
    assert onion_host(f"{A}.onion.") == A
    assert onion_host("example.com") is None
    assert onion_host(None) is None
    assert label_of(f"http://{A}.onion/x") == A
    assert root_url(A) == f"http://{A}.onion/"


@pytest.mark.parametrize(
    "raw,expected",
    [
        (f"http://{A}.onion", f"http://{A}.onion/"),
        (f"HTTP://{A.upper()}.ONION:80/a?b=1#frag", f"http://{A}.onion/a?b=1"),
        (f"http://www.{A}.onion/x", f"http://{A}.onion/x"),
        (f"https://{A}.onion:443/", f"https://{A}.onion/"),
        (f"http://{A}.onion:8080/", f"http://{A}.onion:8080/"),
        (f"http://user:pw@{A}.onion/", f"http://{A}.onion/"),
        ("http://example.com/", None),
        (f"mailto:x@{A}.onion", None),
        (f"http://{A[:-1]}e.onion/", None),
        (f"http://{A}.onion:notaport/", None),
        ("http://[::1", None),
    ],
)
def test_normalize_url(raw, expected):
    assert normalize_url(raw) == expected


def test_normalize_resolves_relative_links():
    assert normalize_url("../b", base=f"http://{A}.onion/a/c") == f"http://{A}.onion/b"
    assert normalize_url(" /z#top ", base=f"http://{A}.onion/a") == f"http://{A}.onion/z"

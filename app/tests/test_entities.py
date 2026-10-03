import base64
import hashlib

from helpers import label
from torsearch.entities import (
    b58check_valid, bech32_valid, extract_entities, extract_page_entities, magnet_uri, parse_magnet,
    pgp_fingerprint,
)
from torsearch.parse import ParsedPage

A = label(1)
GENESIS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
BECH32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"  # BIP-173 test vector (lowercased)
IH = "c12fe1c06bba254a9dc9f519b335aa7c1367a88a"


def _armored_v4_key() -> tuple[str, str]:
    body = b"\x04" + b"\x5f\x00\x00\x00" + b"\x01" + b"\x00\x08\xff" + b"\x00\x08\x03"
    packet = bytes([0x99]) + len(body).to_bytes(2, "big") + body  # old-format tag 6, 2-byte length
    expected = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
    b64 = base64.b64encode(packet).decode()
    armor = (
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
        "Comment: test key\n"
        f"{b64}\n"
        "=abcd\n"
        "-----END PGP PUBLIC KEY BLOCK-----"
    )
    return armor, expected


def test_validators():
    assert b58check_valid(GENESIS)
    assert not b58check_valid(GENESIS[:-1] + "b")
    assert not b58check_valid("0OIl")
    assert bech32_valid(BECH32) and bech32_valid(BECH32.upper())
    assert not bech32_valid(BECH32[:-1] + "5")
    assert not bech32_valid("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")  # testnet hrp


def test_pgp_fingerprint_parses_v4_public_key_packet():
    armor, expected = _armored_v4_key()
    inner = armor.split("-----BEGIN PGP PUBLIC KEY BLOCK-----")[1].split("-----END")[0]
    assert pgp_fingerprint(inner) == expected
    assert pgp_fingerprint("not base64 !!!") is None


def test_extract_entities_finds_every_kind():
    armor, fp = _armored_v4_key()
    xmr = "4A" + "x" * 93
    text = f"""
    Donate BTC {GENESIS} or {BECH32.upper()} (bad: {GENESIS[:-1]}b)
    XMR: {xmr}
    ETH 0x52908400098527886E0F7030069857D2E4169EE7
    Mail Admin@Mail.Example.com, not an email: logo@2x.png
    Telegram https://t.me/darkchannel and t.me/joinchat/abcdef
    Jabber: alice@xmpp.jp
    Session 05{'a' * 64}
    Mirror: http://{A}.onion/
    {armor}
    """
    found = extract_entities(text)
    assert ("btc", GENESIS) in found
    assert ("btc", BECH32) in found
    assert ("btc", GENESIS[:-1] + "b") not in found
    assert ("xmr", xmr) in found
    assert ("eth", "0x52908400098527886e0f7030069857d2e4169ee7") in found
    assert ("email", "admin@mail.example.com") in found
    assert not any(v == "logo@2x.png" for _, v in found)
    assert ("telegram", "darkchannel") in found
    assert not any(k == "telegram" and v == "joinchat" for k, v in found)
    assert ("xmpp", "alice@xmpp.jp") in found
    assert ("session", "05" + "a" * 64) in found
    assert ("onion", A) in found
    assert ("pgp", fp) in found


def test_extract_entities_on_plain_text_is_empty():
    assert extract_entities("nothing to see here") == {}


def test_parse_magnet_hex_base32_and_metadata():
    uri = f"magnet:?xt=urn:btih:{IH.upper()}&dn=Some+Movie+%282024%29&xl=1048576&tr=udp%3A%2F%2Ftracker.example%3A1337"
    assert parse_magnet(uri) == (IH, {
        "name": "Some Movie (2024)", "size": 1048576, "trackers": ["udp://tracker.example:1337"],
    })
    b32 = base64.b32encode(bytes.fromhex(IH)).decode()
    assert parse_magnet(f"magnet:?xt=urn:btih:{b32}") == (IH, {})
    v2 = "1220" + "ab" * 32
    assert parse_magnet(f"magnet:?xt=urn:btmh:{v2.upper()}&dn=x") == (v2, {"name": "x"})
    assert parse_magnet(f"magnet:?xt=urn:btmh:{v2}&xt=urn:btih:{IH}")[0] == IH
    assert parse_magnet("magnet:?dn=no+hash") is None
    assert parse_magnet("magnet:?xt=urn:btih:nothex") is None
    many = "&".join(f"tr=http://t{i}.example/a" for i in range(15))
    assert len(parse_magnet(f"magnet:?xt=urn:btih:{IH}&xl=big&{many}")[1]["trackers"]) == 10


def test_magnet_uri_round_trips():
    uri = magnet_uri(IH, "A & B (2024)", ["udp://t.example:1337/announce"])
    assert parse_magnet(uri) == (IH, {"name": "A & B (2024)", "trackers": ["udp://t.example:1337/announce"]})
    v2 = "1220" + "ab" * 32
    assert magnet_uri(v2) == f"magnet:?xt=urn:btmh:{v2}" and parse_magnet(magnet_uri(v2)) == (v2, {})


def test_extract_entities_finds_magnets_in_text():
    found = extract_entities(f"grab it: magnet:?xt=urn:btih:{IH}&dn=Leak+Archive.zip. thanks")
    assert found[("magnet", IH)] == {"name": "Leak Archive.zip"}


def test_extract_entities_keeps_only_public_ips():
    text = """
    origin 178.17.170.137, game 51.81.182.151:25572 v6 2606:4700:4700::1111 and [2a00:1450:4001:82a::200e]:443
    private 10.0.0.1 127.0.0.1 192.168.1.20 doc 192.0.2.1 multicast 224.0.0.1 v6doc 2001:db8::1 fe80::1
    versions v1.2.3.4 jquery-1.2.3.4.min.js kernel 5.15.153.1.2 time 12:30:45 mac 00:1a:2b:3c:4d:5e
    Proxy Goblin 2.5.9.1 - parser, VPN PRO (version 1.9.0.187), System Mechanic (18.7.3.176), openresty/1.27.1.2
    """
    ips = {v for k, v in extract_entities(text) if k == "ip"}
    assert ips == {"178.17.170.137", "51.81.182.151", "2606:4700:4700::1111", "2a00:1450:4001:82a::200e"}


def test_fediverse_handle_is_not_an_email():
    found = extract_entities("toot @alice@mastodon.social, mail bob@example.com")
    assert ("mastodon", "alice@mastodon.social") in found
    assert ("email", "alice@mastodon.social") not in found
    assert ("email", "bob@example.com") in found
    assert ("x", "darkops") in extract_entities("https://x.com/DarkOps")


def test_extract_page_entities_merges_headers_links_and_text():
    parsed = ParsedPage(
        text="contact ops@example.com, server 185.83.155.21",
        hrefs=[
            (f"magnet:?xt=urn:btih:{IH}", "Ubuntu 24.04 ISO"),
            ("magnet:?xt=urn:btih:" + "1" * 40, "Magnet link"),
            ("mailto:sales@example.com", "mail us"),
            ("http://185.83.155.21:8080/panel", "panel"),
            ("https://t.me/somechannel", "tg"),
        ],
    )
    found = extract_page_entities(parsed, {"x-real-ip": "93.184.216.34", "server": "nginx/1.25.3"})
    assert found[("magnet", IH)] == {"name": "Ubuntu 24.04 ISO"}
    assert found[("magnet", "1" * 40)] == {}
    assert ("email", "sales@example.com") in found and ("email", "ops@example.com") in found
    assert ("telegram", "somechannel") in found
    assert found[("ip", "93.184.216.34")] == {"in": "header:x-real-ip"}
    assert found[("ip", "185.83.155.21")] == {"in": "link"}

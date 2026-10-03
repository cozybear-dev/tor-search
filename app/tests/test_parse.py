from helpers import label
from torsearch.parse import clean_text, parse_html, parse_text

A = label(1)
B = label(2)

HTML = f"""<html lang="EN"><head><title> My
 Forum </title>
<meta name="description" content="A test forum">
<meta property="og:title" content="OG">
<meta name="generator" content="phpBB">
<meta charset="utf-8">
<link rel="shortcut icon" href="/fav.ico">
<style>.x{{color:red}}</style></head>
<body><h1>Welcome</h1><script>var secret=1;</script>
<p>Contact   us</p>
<a href="/login">Log in</a><a href="http://{B}.onion/">Other site</a>
<a href="https://example.com/">clearnet</a><a href="/login#top">dup</a><a>no href</a>
</body></html>"""


def test_parse_html_extracts_metadata_text_and_links():
    p = parse_html(HTML, f"http://{A}.onion/index.php")
    assert p.title == "My Forum"
    assert p.meta["description"] == "A test forum"
    assert p.meta["og:title"] == "OG"
    assert p.meta["generator"] == "phpBB"
    assert p.lang == "en"
    assert "Welcome" in p.text and "Contact us" in p.text
    assert "secret" not in p.text and "color" not in p.text
    assert p.links == [
        (f"http://{A}.onion/login", "Log in"),
        (f"http://{B}.onion/", "Other site"),
    ]
    assert p.favicon_url == f"http://{A}.onion/fav.ico"


def test_parse_html_respects_base_href():
    html = f'<head><base href="http://{B}.onion/sub/"></head><a href="x">x</a>'
    assert parse_html(html, f"http://{A}.onion/").links == [(f"http://{B}.onion/sub/x", "x")]


def test_parse_html_tolerates_broken_markup_and_empty_input():
    p = parse_html("<title>x</title><p>unclosed <b>bold", f"http://{A}.onion/")
    assert p.title == "x" and "bold" in p.text
    empty = parse_html("", f"http://{A}.onion/")
    assert empty.title == "" and empty.text == "" and empty.links == []


def test_parse_text_and_clean_text_collapse_whitespace_but_keep_lines():
    assert clean_text("a \t b\n\n\n  c ") == "a b\nc"
    assert parse_text("a  b\n\n\n c ").text == "a b\nc"


def test_parse_html_keeps_non_onion_hrefs_for_entity_extraction():
    html = f"""<a href="/local">local</a><a href="http://{B}.onion/">onion</a>
    <a href="magnet:?xt=urn:btih:{'a' * 40}&amp;dn=Big+File"> Big   File </a>
    <a href="https://x.com/someone">X</a><a href="https://x.com/someone">dup</a>
    <a href="mailto:ops@example.com">mail</a><a href="javascript:void(0)">js</a>"""
    p = parse_html(html, f"http://{A}.onion/")
    assert p.hrefs == [
        (f"magnet:?xt=urn:btih:{'a' * 40}&dn=Big+File", "Big File"),
        ("https://x.com/someone", "X"),
        ("mailto:ops@example.com", "mail"),
    ]
    assert [u for u, _ in p.links] == [f"http://{A}.onion/local", f"http://{B}.onion/"]

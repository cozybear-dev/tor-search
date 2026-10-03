"""I5: CSRF/DNS-rebinding hardening for the web UI.

The reviewer demonstrated this against the live stack: a plain POST with
`Origin: http://evil.example` was accepted (303) and mutated state, and a request
with `Host: evil.example` was accepted (200). Both must now be rejected.
"""
from helpers import label

A = label(1)


async def test_foreign_origin_post_is_rejected(client):
    r = await client.post(
        "/admin/seeds", data={"text": A}, headers={"origin": "http://evil.example"},
    )
    assert r.status_code == 403


async def test_foreign_referer_post_is_rejected_when_origin_absent(client):
    r = await client.post(
        "/admin/seeds", data={"text": A}, headers={"referer": "http://evil.example/attack"},
    )
    assert r.status_code == 403


async def test_same_origin_post_is_allowed(client):
    r = await client.post(
        "/admin/seeds", data={"text": A}, headers={"origin": "http://test"},
    )
    assert r.status_code == 303


async def test_post_without_origin_or_referer_is_allowed(client):
    # curl, the test client by default, and most non-browser clients send neither -
    # they must not be blocked (only a browser cross-site form/fetch carries these).
    r = await client.post("/admin/seeds", data={"text": A})
    assert r.status_code == 303


async def test_opaque_null_origin_post_is_rejected(client):
    # Sandboxed iframes and privacy-redirected requests send `Origin: null`;
    # it proves nothing about the sender, so it stays rejected.
    r = await client.post("/admin/seeds", data={"text": A}, headers={"origin": "null"})
    assert r.status_code == 403


async def test_pages_use_a_referrer_policy_that_keeps_same_origin_posts_working(client):
    # With `no-referrer`, browsers send `Origin: null` on the app's own form posts,
    # which the check above rejects - every button in the UI returned 403.
    body = (await client.get("/admin")).text
    assert '<meta name="referrer" content="same-origin">' in body
    assert "no-referrer" not in body


async def test_bad_host_header_is_rejected(client):
    r = await client.get("/admin", headers={"host": "evil.example"})
    assert r.status_code == 400


async def test_allowed_host_still_works(client):
    r = await client.get("/admin", headers={"host": "127.0.0.1"})
    assert r.status_code == 200

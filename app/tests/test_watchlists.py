from helpers import label, seed_page
from torsearch.watchlists import Watchlist, evaluate, load_watchlists, match_local

A = label(1)


def test_match_local_keyword_and_regex():
    wls = [
        Watchlist(1, "acme", "keyword", "ACME Corp"),
        Watchlist(2, "cards", "regex", r"\b4[0-9]{15}\b"),
        Watchlist(3, "broken", "regex", "([bad"),
        Watchlist(4, "fts", "fts", "ignored locally"),
    ]
    assert match_local(wls, "leak of acme corp data, card 4111111111111111") == [1, 2]
    assert match_local(wls, "nothing") == []


async def test_evaluate_creates_alerts_once_including_fts(db):
    _, _, sid = await seed_page(db, A, title="Leak", text="Database dumps of Acme Corporation employees")
    async with db.acquire() as c:
        await c.execute(
            "INSERT INTO watchlists(name, kind, pattern) VALUES "
            "('kw', 'keyword', 'acme'), ('fts', 'fts', 'employee dump'), "
            "('miss', 'fts', 'ransomware'), ('off', 'keyword', 'acme')"
        )
        await c.execute("UPDATE watchlists SET enabled = false WHERE name = 'off'")
        wls = await load_watchlists(c)
        assert {w.name for w in wls} == {"kw", "fts", "miss"}
        text = "Leak\nDatabase dumps of Acme Corporation employees"
        matched = await evaluate(c, sid, text, wls)
        again = await evaluate(c, sid, text, wls)
        names = [r["name"] for r in await c.fetch(
            "SELECT w.name FROM alerts a JOIN watchlists w ON w.id = a.watchlist_id ORDER BY w.name"
        )]
    assert matched == again and len(matched) == 2
    assert names == ["fts", "kw"]

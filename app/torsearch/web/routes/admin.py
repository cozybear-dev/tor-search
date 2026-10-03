import re
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from torsearch.blocklist import Blocklist, load_blocklist, parse_entry
from torsearch.onion import extract_onions
from torsearch.seeder.runner import BLOCKLIST_JOB
from torsearch.store import apply_content_rules, block_onion, register_onions
from torsearch.web import queries
from torsearch.web.deps import get_conn, render

router = APIRouter(prefix="/admin")


def _back(msg: str) -> RedirectResponse:
    return RedirectResponse(f"/admin?msg={quote(msg)}", status_code=303)


async def _page(request, conn, *, msg=None, error=None, status_code=200):
    return await render(
        request, conn, "admin.html", status_code=status_code, msg=msg, error=error, **await queries.admin_overview(conn)
    )


@router.get("", response_class=HTMLResponse)
async def admin_page(request: Request, msg: str | None = None, conn=Depends(get_conn)):
    return await _page(request, conn, msg=msg)


@router.post("/seeds")
async def add_seeds(text: str = Form(""), conn=Depends(get_conn)):
    labels = extract_onions(text)
    for line in text.splitlines():
        entry = parse_entry(line)
        if entry and entry[1] == "addr":
            labels.add(entry[0])
    blocklist = await load_blocklist(conn)
    new = await register_onions(conn, [(lbl, "manual-ui", None) for lbl in labels], blocklist)
    return _back(f"{len(labels)} valid onions submitted, {new} new")


@router.post("/rules")
async def add_rule(
    request: Request, kind: str = Form(""), pattern: str = Form(""), action: str = Form(""), conn=Depends(get_conn)
):
    error = None
    if kind not in ("keyword", "regex") or action not in ("block", "flag") or not pattern.strip():
        error = "Kind must be keyword/regex, action block/flag, and a pattern is required."
    elif kind == "regex":
        try:
            re.compile(pattern)
        except re.error as exc:
            error = f"Invalid regex: {exc}"
    if error:
        return await _page(request, conn, error=error, status_code=400)
    await conn.execute(
        "INSERT INTO blocklist_rules(kind, pattern, action) VALUES ($1, $2, $3)", kind, pattern.strip(), action
    )
    return _back("Rule added. It applies to newly crawled pages; use 'Apply block rules now' for existing ones.")


@router.post("/rules/{rule_id}/delete")
async def delete_rule(rule_id: int, conn=Depends(get_conn)):
    await conn.execute("DELETE FROM blocklist_rules WHERE id = $1", rule_id)
    return _back("Rule deleted.")


@router.post("/apply-rules")
async def apply_rules(conn=Depends(get_conn)):
    blocked = await apply_content_rules(conn, await load_blocklist(conn))
    return _back(f"{blocked} onions blocked by content rules.")


@router.post("/blocklist-sources")
async def add_blocklist_source(location: str = Form(""), conn=Depends(get_conn)):
    location = location.strip()
    if location:
        await conn.execute("INSERT INTO blocklist_sources(location) VALUES ($1) ON CONFLICT DO NOTHING", location)
        await conn.execute("DELETE FROM seed_runs WHERE source = $1", BLOCKLIST_JOB)
    return _back("Blocklist source added; the seeder will load it within a minute.")


@router.post("/blocklist-sources/{source_id}/delete")
async def delete_blocklist_source(source_id: int, conn=Depends(get_conn)):
    await conn.execute("DELETE FROM blocklist_sources WHERE id = $1", source_id)
    return _back("Blocklist source removed. Onions it already blocked stay blocked.")


@router.post("/block")
async def block_entry(request: Request, entry: str = Form(""), conn=Depends(get_conn)):
    parsed = parse_entry(entry)
    if parsed is None:
        return await _page(request, conn, error="Enter an onion address/URL or an MD5/SHA-256 hex hash.", status_code=400)
    value, algo = parsed
    await conn.execute(
        "INSERT INTO blocklist_entries(value, algo, source_id) VALUES ($1, $2, NULL) ON CONFLICT DO NOTHING", value, algo
    )
    single = Blocklist({(value, algo)})
    blocked = 0
    for row in await conn.fetch("SELECT id, address FROM onions WHERE NOT blocked"):
        if single.address_blocked(row["address"]):
            await block_onion(conn, row["id"], "manual")
            blocked += 1
    return _back(f"Blocklist entry added; {blocked} stored onion(s) blocked.")


@router.post("/recrawl/{address}")
async def recrawl(address: str, conn=Depends(get_conn)):
    address = address.lower().removesuffix(".onion")
    await conn.execute(
        "UPDATE onions SET next_crawl_at = now(), locked_until = NULL WHERE address = $1 AND NOT blocked", address
    )
    return RedirectResponse(f"/onion/{address}", status_code=303)


@router.post("/run-seeders")
async def run_seeders(conn=Depends(get_conn)):
    await conn.execute("DELETE FROM seed_runs")
    return _back("All discovery sources will re-run within a minute.")

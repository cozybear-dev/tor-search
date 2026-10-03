from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from torsearch.entities import ENTITY_KINDS, magnet_uri
from torsearch.social import profile_url
from torsearch.web import queries
from torsearch.web.deps import get_conn, render

router = APIRouter()


@router.get("/entities", response_class=HTMLResponse)
async def entities_page(request: Request, kind: str = "", q: str = "", conn=Depends(get_conn)):
    kind_filter = kind if kind in ENTITY_KINDS else None
    q_filter = q.replace("\x00", "").strip()[:200] or None
    rows = await queries.list_entities(conn, kind_filter, q_filter)
    return await render(request, conn, "entities.html", rows=rows, kind=kind_filter, q=q_filter or "", kinds=ENTITY_KINDS)


@router.get("/entity/{entity_id}", response_class=HTMLResponse)
async def entity_page(request: Request, entity_id: int, conn=Depends(get_conn)):
    entity, sightings = await queries.entity_detail(conn, entity_id)
    if entity is None:
        raise HTTPException(status_code=404)
    ctx = {"profile": profile_url(entity["kind"], entity["value"]), "magnet": None, "trackers": []}
    if entity["kind"] == "magnet":
        name = next((row["meta"]["name"] for row in sightings if row["meta"].get("name")), None)
        ctx["trackers"] = list(dict.fromkeys(t for row in sightings for t in row["meta"].get("trackers", [])))[:20]
        ctx["magnet"] = magnet_uri(entity["value"], name, ctx["trackers"])
    return await render(request, conn, "entity.html", e=entity, sightings=sightings, **ctx)


@router.get("/watchlists", response_class=HTMLResponse)
async def watchlists_page(request: Request, backfilled: int | None = None, conn=Depends(get_conn)):
    return await render(
        request, conn, "watchlists.html", watchlists=await queries.list_watchlists(conn),
        kinds=queries.WATCHLIST_KINDS, error=None, form={}, backfilled=backfilled,
    )


@router.post("/watchlists")
async def create_watchlist(
    request: Request, name: str = Form(""), kind: str = Form("keyword"), pattern: str = Form(""),
    conn=Depends(get_conn),
):
    error = queries.validate_watchlist(name, kind, pattern)
    if error:
        return await render(
            request, conn, "watchlists.html", status_code=400, watchlists=await queries.list_watchlists(conn),
            kinds=queries.WATCHLIST_KINDS, error=error, form={"name": name, "kind": kind, "pattern": pattern},
            backfilled=None,
        )
    wid = await queries.create_watchlist(conn, name.strip(), kind, pattern.strip())
    backfilled = await queries.backfill_watchlist(conn, wid)
    return RedirectResponse(f"/watchlists?backfilled={backfilled}", status_code=303)


@router.post("/watchlists/{watchlist_id}/delete")
async def delete_watchlist(watchlist_id: int, conn=Depends(get_conn)):
    await queries.delete_watchlist(conn, watchlist_id)
    return RedirectResponse("/watchlists", status_code=303)


@router.get("/alerts", response_class=HTMLResponse)
async def alerts_page(request: Request, conn=Depends(get_conn)):
    return await render(request, conn, "alerts.html", alerts=await queries.list_alerts(conn))


@router.post("/alerts/seen")
async def alerts_seen(conn=Depends(get_conn)):
    await queries.mark_alerts_seen(conn)
    return RedirectResponse("/alerts", status_code=303)


@router.get("/mirrors", response_class=HTMLResponse)
async def mirrors_page(request: Request, conn=Depends(get_conn)):
    return await render(request, conn, "mirrors.html", **await queries.mirror_groups(conn))

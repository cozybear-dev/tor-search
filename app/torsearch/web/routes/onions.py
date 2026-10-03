from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from torsearch.web import queries
from torsearch.web.deps import get_conn, render

router = APIRouter()
STATUSES = ("up", "down", "dead", "unknown")


@router.get("/onions", response_class=HTMLResponse)
async def onions_page(request: Request, status: str = "", sort: str = "reliability", page: int = 1, conn=Depends(get_conn)):
    status_filter = status if status in STATUSES else None
    sort = sort if sort in queries.ONION_SORTS else "reliability"
    page = max(1, page)
    rows, has_next = await queries.list_onions(conn, status_filter, sort, offset=(page - 1) * 50)
    base = {k: v for k, v in {"status": status_filter or "", "sort": sort}.items() if v}
    return await render(
        request, conn, "onions.html", rows=rows, status=status_filter, sort=sort, statuses=STATUSES,
        sorts=list(queries.ONION_SORTS), page=page, has_next=has_next,
        prev_qs=urlencode({**base, "page": page - 1}), next_qs=urlencode({**base, "page": page + 1}),
    )


@router.get("/new", response_class=HTMLResponse)
async def new_page(request: Request, hours: int = 24, page: int = 1, conn=Depends(get_conn)):
    hours = hours if hours in queries.NEW_WINDOWS else 24
    page = max(1, page)
    rows, has_next = await queries.new_onions(conn, hours, offset=(page - 1) * queries.NEW_PAGE_SIZE)
    return await render(
        request, conn, "new.html", rows=rows, summary=await queries.new_onion_summary(conn, hours),
        hours=hours, windows=queries.NEW_WINDOWS, page=page, has_next=has_next,
        prev_qs=urlencode({"hours": hours, "page": page - 1}), next_qs=urlencode({"hours": hours, "page": page + 1}),
    )


@router.get("/screenshot/{address}")
async def screenshot(address: str, size: str = "full", conn=Depends(get_conn)):
    image = await queries.screenshot(conn, address.lower().removesuffix(".onion"), thumb=size == "thumb")
    if image is None:
        raise HTTPException(status_code=404)
    return Response(
        image, media_type="image/jpeg",
        headers={"cache-control": "private, max-age=3600", "x-content-type-options": "nosniff"},
    )


@router.get("/onion/{address}", response_class=HTMLResponse)
async def onion_page(request: Request, address: str, conn=Depends(get_conn)):
    detail = await queries.onion_detail(conn, address.lower().removesuffix(".onion"))
    if detail is None or detail["o"]["blocked"]:
        raise HTTPException(status_code=404)
    return await render(request, conn, "onion.html", **detail)


@router.get("/page/{page_id}", response_class=HTMLResponse)
async def page_page(request: Request, page_id: int, conn=Depends(get_conn)):
    page, snapshots = await queries.page_history(conn, page_id)
    if page is None:
        raise HTTPException(status_code=404)
    return await render(request, conn, "page.html", page=page, snapshots=snapshots)


@router.get("/snapshot/{snapshot_id}", response_class=HTMLResponse)
async def snapshot_page(request: Request, snapshot_id: int, conn=Depends(get_conn)):
    snap = await queries.get_snapshot(conn, snapshot_id)
    if snap is None:
        raise HTTPException(status_code=404)
    return await render(request, conn, "snapshot.html", s=snap)


@router.get("/diff", response_class=HTMLResponse)
async def diff_page(request: Request, a: int, b: int, conn=Depends(get_conn)):
    old, new = await queries.get_snapshot(conn, a), await queries.get_snapshot(conn, b)
    if old is None or new is None or old["page_id"] != new["page_id"]:
        raise HTTPException(status_code=404)
    return await render(
        request, conn, "diff.html", old=old, new=new,
        lines=queries.diff_lines(f"{old['title'] or ''}\n{old['body_text']}", f"{new['title'] or ''}\n{new['body_text']}"),
    )

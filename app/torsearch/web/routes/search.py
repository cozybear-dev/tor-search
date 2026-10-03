from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from torsearch.entities import ENTITY_KINDS
from torsearch.web import queries
from torsearch.web.deps import get_conn, render

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
async def home(request: Request, conn=Depends(get_conn)):
    return await render(request, conn, "index.html", stats=await queries.stats(conn), sources=await queries.seed_runs(conn))


@router.get("/search", response_class=HTMLResponse)
async def search_page(
    request: Request, q: str = "", online: bool = False, contains: bool = False, lang: str = "",
    entity: str = "", page: int = 1,
    conn=Depends(get_conn),
):
    q = q.replace("\x00", "").strip()[:500]
    if not q:
        return RedirectResponse("/", status_code=303)
    page = max(1, min(page, 50))
    kind = entity if entity in ENTITY_KINDS else None
    lang_filter = "".join(ch for ch in lang.lower() if ch.isalpha() or ch == "-")[:8] or None
    filters = {"online_only": online, "lang": lang_filter, "entity_kind": kind}
    offset = (page - 1) * queries.PAGE_SIZE
    results, has_next, error, total_label = [], False, None, "0"
    if not contains:
        try:
            results, has_next, total = await queries.search(
                conn, q, offset=offset, cache=request.app.state.search_cache, **filters,
            )
            total_label = f"{total}+" if total >= queries.COUNT_CAP else str(total)
        except queries.SearchTimeout:
            error = "The search took too long. Add more words or filters to narrow it down."
    elif len(q) < queries.MIN_CONTAINS_CHARS:
        error = f"'contains' search needs at least {queries.MIN_CONTAINS_CHARS} characters."
    else:
        try:
            results, has_next = await queries.search_contains(conn, q, offset=offset, **filters)
        except queries.SearchTimeout:
            error = "The search took too long. Use a longer or more specific fragment, or add filters."
    if contains:
        shown = offset + len(results)
        total_label = f"{shown}+" if has_next else str(shown)
    base = {k: v for k, v in {
        "q": q, "online": "1" if online else "", "contains": "1" if contains else "",
        "lang": lang_filter or "", "entity": kind or "",
    }.items() if v}
    return await render(
        request, conn, "search.html",
        q=q, online=online, contains=contains, error=error, lang=lang_filter, entity=kind, entity_kinds=ENTITY_KINDS,
        results=results, page=page, has_next=has_next,
        total_label=total_label,
        prev_qs=urlencode({**base, "page": page - 1}), next_qs=urlencode({**base, "page": page + 1}),
    )

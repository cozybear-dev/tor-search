import asyncio
import logging

from playwright.async_api import Browser, async_playwright

from torsearch.config import Settings, get_settings
from torsearch.db import create_pool
from torsearch.fetch import Fetcher
from torsearch.screenshot import queue
from torsearch.screenshot.render import RenderError, launch, render, tor_serve
from torsearch.service import build_fetcher, install_stop_handlers, sleep_or_stop

log = logging.getLogger(__name__)
IDLE = 30


async def shoot(pool, browser: Browser, fetcher: Fetcher, settings: Settings, job: queue.Job) -> None:
    if queue.content_filtered(job.text):
        async with pool.acquire() as conn:
            await queue.save_failure(conn, job.onion_id, queue.SKIPPED, final=True)
        log.info("skipped %s: content filter", job.label)
        return
    error = None
    try:
        # A new circuit (and maybe Tor instance) per attempt.
        async with asyncio.timeout(settings.screenshot_timeout * 2), fetcher.session(f"{job.label}#{job.attempt}") as session:
            image, thumb = await render(browser, job.label, tor_serve(session), timeout=settings.screenshot_timeout)
    except RenderError as exc:
        error = str(exc)
    except TimeoutError:
        error = "timeout"
    except Exception as exc:  # noqa: BLE001 - a browser failure is this attempt's error
        error = f"{type(exc).__name__}: {str(exc).splitlines()[0] if str(exc) else ''}"[:200]
    async with pool.acquire() as conn:
        if error is None:
            await queue.save_shot(conn, job.onion_id, image, thumb)
        else:
            await queue.save_failure(conn, job.onion_id, error)
    log.info("screenshot of %s (attempt %d): %s", job.label, job.attempt, error or "ok")


async def worker_loop(pool, browser: Browser, fetcher: Fetcher, settings: Settings, stop: asyncio.Event) -> None:
    while not stop.is_set():
        if not browser.is_connected():
            # Docker restarts the service with a fresh browser.
            log.error("browser disconnected; exiting")
            stop.set()
            return
        try:
            async with pool.acquire() as conn:
                job = await queue.claim(conn)
        except Exception:
            log.exception("claim failed")
            await sleep_or_stop(stop, 15)
            continue
        if job is None:
            await sleep_or_stop(stop, IDLE)
            continue
        await shoot(pool, browser, fetcher, settings, job)


async def main() -> None:
    settings = get_settings()
    pool = await create_pool(settings.database_url, max_size=settings.screenshot_concurrency + 2)
    fetcher = build_fetcher(settings)
    stop = asyncio.Event()
    install_stop_handlers(stop)
    async with pool.acquire() as conn:
        purged = await queue.purge_filtered(conn)
    if purged:
        log.info("dropped %d previews the content filter now matches", purged)
    async with async_playwright() as pw:
        browser = await launch(pw)
        log.info("screenshotter starting with %d workers", settings.screenshot_concurrency)
        await asyncio.gather(*(
            worker_loop(pool, browser, fetcher, settings, stop) for _ in range(settings.screenshot_concurrency)
        ))
        await browser.close()
    await pool.close()

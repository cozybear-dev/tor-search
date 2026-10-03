import asyncio
import logging
import sys

USAGE = (
    "usage: python -m torsearch "
    "{migrate|seeder|crawler|monitor|screenshotter|web|backfill-markup|backfill-entities}"
)


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    cmd = argv[0] if argv else ""
    if cmd == "migrate":
        from torsearch.db import run_migrate
        asyncio.run(run_migrate())
    elif cmd == "crawler":
        from torsearch.crawler.worker import main as crawler_main
        asyncio.run(crawler_main())
    elif cmd == "monitor":
        from torsearch.monitor.main import main as monitor_main
        asyncio.run(monitor_main())
    elif cmd == "screenshotter":
        from torsearch.screenshot.main import main as screenshot_main
        asyncio.run(screenshot_main())
    elif cmd == "seeder":
        from torsearch.seeder.runner import main as seeder_main
        asyncio.run(seeder_main())
    elif cmd == "backfill-markup":
        from torsearch.crawler.backfill import main as backfill_main
        asyncio.run(backfill_main())
    elif cmd == "backfill-entities":
        from torsearch.crawler.backfill import entities_main
        asyncio.run(entities_main())
    elif cmd == "web":
        import uvicorn
        uvicorn.run("torsearch.web.app:create_app", factory=True, host="0.0.0.0", port=8080)
    else:
        print(USAGE, file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()

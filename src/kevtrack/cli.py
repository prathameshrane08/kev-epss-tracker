"""Command line: kevtrack init-db | ingest | backfill | changes | serve"""

from __future__ import annotations

import argparse
import json
from datetime import date

from . import changes, db, ingest


def _print_result(label: str, status: str, report) -> None:
    print(f"{label}: {status}")
    for e in report.errors:
        print(f"  error:   {e}")
    for w in report.warnings:
        print(f"  warning: {w}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="kevtrack")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db", help="create the tables")
    sub.add_parser("ingest", help="fetch today's KEV catalog and the latest EPSS scores")
    b = sub.add_parser("backfill", help="load EPSS scores for the previous N days")
    b.add_argument("--days", type=int, default=30)
    c = sub.add_parser("changes", help="what changed between two days")
    c.add_argument("--start", type=date.fromisoformat, required=True)
    c.add_argument("--end", type=date.fromisoformat, default=date.today())
    c.add_argument("--min-delta", type=float, default=0.1)
    lag = sub.add_parser("lag", help="EPSS before vs after CVEs were added to KEV")
    lag.add_argument("--start", type=date.fromisoformat, required=True)
    lag.add_argument("--end", type=date.fromisoformat, required=True)
    lag.add_argument("--after-days", type=int, default=7)
    s = sub.add_parser("serve", help="run the HTTP API")
    s.add_argument("--port", type=int, default=8000)
    args = p.parse_args(argv)

    if args.cmd == "serve":
        import uvicorn

        uvicorn.run("kevtrack.api:app", port=args.port)
        return 0

    with db.connect() as conn:
        if args.cmd == "init-db":
            db.init_schema(conn)
            print("tables ready")
        elif args.cmd == "ingest":
            today = date.today()
            status, report = ingest.ingest_kev(conn, today)
            _print_result("KEV", status, report)
            day, status, report = ingest.ingest_latest_epss(conn, today)
            _print_result(f"EPSS {day}", status, report)
        elif args.cmd == "backfill":
            for day, status in ingest.backfill_epss(conn, date.today(), args.days):
                print(f"EPSS {day}: {status}")
        elif args.cmd == "changes":
            result = {
                "kev": changes.kev_changes(conn, args.start, args.end),
                "epss": changes.epss_movers(conn, args.start, args.end, min_delta=args.min_delta),
            }
            print(json.dumps(result, indent=2, default=str))
        elif args.cmd == "lag":
            result = changes.epss_around_kev_listing(conn, args.start, args.end, args.after_days)
            print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

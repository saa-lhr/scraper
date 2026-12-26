#!/usr/bin/env python3
"""Bounded live check, writing history only for explicitly supplied route/date pairs."""
import argparse
from datetime import date
import fcntl
import json
import os
import saa_scrape as s
from sweep import search_date, flight_rows


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cases", nargs="+", help="ORG-DST:YYYY-MM-DD")
    p.add_argument("--proxy", type=int, default=0)
    p.add_argument("--force-refresh", action="store_true")
    p.add_argument("--fresh-cookie-each-case", action="store_true", help="Clear only reese84 before each case to verify fresh browser minting")
    args = p.parse_args()
    cases = []
    for case in args.cases:
        route, day = case.split(":", 1)
        origin, destination = route.upper().split("-")
        cases.append((origin, destination, date.fromisoformat(day)))
    with open(os.path.join(s.HOME, ".run.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = s.DB()
        run_id = db.start_run([f"{o}-{d}" for o, d, _ in cases], 0)
        browser = None
        failed = 0
        inserted = 0
        try:
            for o, d, dt in cases:
                db.observe(run_id, o, d, dt.isoformat(), "pending", "Explicit smoke test, not a full sweep")
            browser = s.SAABrowser(proxy=s.PROXIES[args.proxy])
            browser.ensure_login(force_refresh=args.force_refresh)
            for o, d, dt in cases:
                try:
                    if args.fresh_cookie_each_case:
                        browser.imperva.clear_cookie()
                    flights, cells, detail = search_date(s, browser, o, d, dt)
                    inserted += db.add_flights(run_id, flight_rows(o, d, flights))
                    db.add_calendar(run_id, o, d, cells)
                    db.observe(run_id, o, d, dt.isoformat(), "complete", detail, flights)
                    s.log(json.dumps({"route": f"{o}-{d}", "date": dt.isoformat(), "offers": len(flights),
                                      "cabins": sorted({f['cabin'] for f in flights}), "evidence": detail}))
                except Exception as exc:
                    failed += 1
                    db.observe(run_id, o, d, dt.isoformat(), "error", str(exc)[:300])
                    s.log(f"Smoke unresolved {o}-{d} {dt}: {str(exc)[:300]}")
        except BaseException:
            failed += 1
            raise
        finally:
            if browser:
                browser.close()
            db.finish_run(run_id, "error" if failed else "partial", flights_inserted=inserted,
                          notes="Explicit smoke test only; not evidence of a complete sweep")
            db.close()
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())

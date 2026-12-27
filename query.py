#!/usr/bin/env python3
"""Inspect the append-only SAA award history database."""
import argparse
import sqlite3
from pathlib import Path
from route_validation import validate_stored_row, RouteMismatch

DB = str(Path(__file__).with_name("saa_awards.db"))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--db", default=DB, help="SQLite history path")
    p.add_argument("--coverage", action="store_true", help="Latest status per route/date/cabin in the selected run")
    p.add_argument("--run-id", type=int, help="Run to inspect, including an older resumed run (default: latest created run)")
    p.add_argument("--route", help="Filter by route, e.g. LHR-JFK")
    p.add_argument("--cabin", help="Filter by cabin: ECONOMY or BUSINESS")
    p.add_argument("--last-runs", type=int, default=3, help="Show latest N run summaries")
    p.add_argument("--latest", type=int, default=30, help="Show latest N valid flight rows")
    p.add_argument("--include-invalid", action="store_true", help="Show preserved invalid history too, with explicit warnings")
    p.add_argument("--summary", action="store_true", help="Show per-route/cabin/date best price from latest run")
    a = p.parse_args()
    c = sqlite3.connect(Path(a.db).resolve().as_uri() + "?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    selected_run = a.run_id if a.run_id is not None else c.execute("SELECT MAX(id) FROM scrape_runs").fetchone()[0]
    print("=== RUNS ===")
    for r in c.execute("SELECT * FROM scrape_runs ORDER BY id DESC LIMIT ?", (a.last_runs,)):
        print(dict(r))
    where, params = [], []
    if a.route:
        where.append("(origin=? AND destination=?)")
        params.extend(a.route.upper().split("-"))
    if a.cabin:
        where.append("cabin=?")
        params.append(a.cabin.upper())
    w = ("WHERE " + " AND ".join(where)) if where else ""
    if a.coverage:
        print(f"=== RUN {selected_run} COVERAGE (pending/error is NOT no seats) ===")
        last = selected_run
        for r in c.execute("""SELECT origin, destination, cabin, status, COUNT(*) AS dates
            FROM search_observations WHERE id IN (
                SELECT MAX(id) FROM search_observations WHERE run_id=?
                GROUP BY origin, destination, departure_date, cabin)
            GROUP BY origin, destination, cabin, status ORDER BY 1,2,3,4""", (last,)):
            print(dict(r))
    def usable(row):
        try:
            validate_stored_row(row)
            return True
        except RouteMismatch as error:
            print(f"WARNING: row #{row['id']} is INVALID: {error}")
            return a.include_invalid

    if a.summary:
        print(f"=== RUN {selected_run} BEST PRICE PER ROUTE/DATE/CABIN ===")
        last = selected_run
        if last:
            best = {}
            for r in c.execute(f"SELECT * FROM award_flights WHERE run_id=? {w.replace('WHERE','AND') if w else ''}", [last] + params):
                if not usable(r):
                    continue
                k = (r["origin"], r["destination"], r["departure_date"], r["cabin"])
                if k not in best or r["miles"] < best[k]["miles"]:
                    best[k] = r
            for k in sorted(best):
                r = best[k]
                print(f"{r['origin']}-{r['destination']} {r['departure_date']} {r['cabin']:8s} "
                      f"{r['miles']:6d} mi + {r['taxes']:7.2f} {r['currency']}  {r['flight_numbers']}  seats={r['seats_left']}")
    elif not a.coverage:
        print("=== LATEST FLIGHT ROWS ===")
        shown = 0
        for r in c.execute(f"SELECT * FROM award_flights {w} ORDER BY id DESC", params):
            if shown >= a.latest:
                break
            if not usable(r):
                continue
            print(tuple(r[k] for k in ('id','run_id','scraped_at','origin','destination','departure_date','cabin',
                                       'rbd','miles','taxes','currency','seats_left','flight_numbers')))
            shown += 1


if __name__ == "__main__":
    main()

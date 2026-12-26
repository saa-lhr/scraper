#!/usr/bin/env python3
"""Inspect the append-only SAA award history database."""
import argparse
import sqlite3
from collections import defaultdict

DB = "/home/chris/saa_scraper/saa_awards.db"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--route", help="Filter by route, e.g. LHR-JFK")
    p.add_argument("--cabin", help="Filter by cabin: ECONOMY or BUSINESS")
    p.add_argument("--last-runs", type=int, default=3, help="Show latest N run summaries")
    p.add_argument("--latest", type=int, default=30, help="Show latest N flight rows")
    p.add_argument("--summary", action="store_true", help="Show per-route/cabin/date best price from latest run")
    a = p.parse_args()
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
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
    if a.summary:
        print("=== LATEST RUN BEST PRICE PER ROUTE/DATE/CABIN ===")
        last = c.execute("SELECT MAX(run_id) FROM award_flights").fetchone()[0]
        if last:
            best = {}
            for r in c.execute(f"SELECT * FROM award_flights WHERE run_id=? {w.replace('WHERE','AND') if w else ''}", [last] + params):
                k = (r["origin"], r["destination"], r["departure_date"], r["cabin"])
                if k not in best or r["miles"] < best[k]["miles"]:
                    best[k] = r
            for k in sorted(best):
                r = best[k]
                print(f"{r['origin']}-{r['destination']} {r['departure_date']} {r['cabin']:8s} "
                      f"{r['miles']:6d} mi + {r['taxes']:7.2f} {r['currency']}  {r['flight_numbers']}  seats={r['seats_left']}")
    else:
        print("=== LATEST FLIGHT ROWS ===")
        for r in c.execute(f"SELECT id, run_id, scraped_at, origin, destination, departure_date, cabin, "
                           f"rbd, miles, taxes, currency, seats_left, flight_numbers "
                           f"FROM award_flights {w} ORDER BY id DESC LIMIT ?", params + [a.latest]):
            print(tuple(r))


if __name__ == "__main__":
    main()

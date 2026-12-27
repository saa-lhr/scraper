"""Complete daily coverage; failures are never converted into empty inventory."""
import json
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from pathlib import Path

from imperva import ImpervaError
from nonecap import NoneCapError
from auth_state import AuthenticationError
from solve_budget import SolveBudget
from proxy_health import HealthPolicy, Settings
from route_validation import RouteMismatch, validate_flights, validate_response_context, save_evidence


def requested_dates(today, days):
    """Inclusive today .. today+days; no undocumented airline-window truncation."""
    if not 0 <= days <= 365:
        raise ValueError("--days must be between 0 and 365")
    return [today + timedelta(days=i) for i in range(days + 1)]


class ScanPaused(RuntimeError):
    """Unresolved protection must not skip dates or rotate away from a CAPTCHA."""


def search_date(s, browser, origin, destination, date):
    """One bounded, cookie-preserving free renewal in the same browser/proxy."""
    protection = browser.imperva
    for recovery in range(2):
        try:
            protection.bootstrap(force=bool(recovery))
            return _search_date_once(s, browser, origin, destination, date)
        except ImpervaError as error:
            try:
                artifact = protection.evidence(error)
            except Exception:
                artifact = None
            s.log(f"Imperva diagnosis: {error.kind}; HTTP={error.status}; evidence={artifact or 'capture unavailable'}")
            if recovery == 0 and error.recoverable:
                s.log("Renewing reese84 on the same proxy/browser, then minting a fresh tripFlow link")
                continue
            raise ImpervaError(error.kind, error.status, artifact, error.retry_after) from None


def _search_date_once(s, browser, origin, destination, date):
    trip = browser.trip_flow(origin, destination, date)
    try:
        validate_response_context(trip, origin, destination, date, "trip_flow_context")
    except RouteMismatch as error:
        _log_route_mismatch(s, error, trip_response=trip)
        raise
    deeplink = (trip.get("url") or s.AMADEUS_BASE + "Override.action") + "?" + urlencode(trip["params"])
    browser.imperva.navigate(deeplink)
    fpr = browser.imperva.wait_action("FlexPricerAwardAvailability.action", timeout=65)
    try:
        validate_response_context(fpr, origin, destination, date, "calendar_fpr_context")
    except RouteMismatch as error:
        _log_route_mismatch(s, error, fpr=fpr)
        raise
    codes = s.fpr_error_codes(fpr)
    if codes:
        if set(codes) == {"66002"}:
            return [], [], "SAA FPR code 66002 for this requested date only"
        raise RuntimeError("FPR error codes: " + ",".join(codes))
    cells = s.parse_calendar(fpr)
    data = fpr.get("data", {}).get("pageDefinitionConfig", {}).get("pageData", {})
    if data.get("business", {}).get("Availability"):
        availability = fpr
    else:
        params = s.dispatcher_params(fpr, date.isoformat())
        if not params:
            raise RuntimeError("FPR has neither Availability nor dispatcher parameters")
        out = s.amadeus_post(browser.cdp, "FlexPricerAvailabilityDispatcherPui.action", params,
                             jsessionid=fpr.get("sessionId"))
        availability = browser.imperva.check_response(out)
    try:
        validate_response_context(availability, origin, destination, date, "inventory_context")
    except RouteMismatch as error:
        _log_route_mismatch(s, error, fpr=fpr, availability=availability)
        raise
    flights, error = s.parse_availability(availability)
    if error:
        raise RuntimeError("Availability could not be verified: " + error)
    try:
        validate_flights(origin, destination, date, flights)
    except RouteMismatch as error:
        _log_route_mismatch(s, error, fpr=fpr, availability=availability, parsed_flights=flights)
        raise
    return flights, cells, "Validated SAA availability response"


def _log_route_mismatch(s, error, **responses):
    import os
    try:
        path = save_evidence(os.path.join(s.HOME, "route-evidence"), error, **responses)
    except OSError:
        path = "capture_unavailable"
    s.log(f"{error}; evidence={path}")


def flight_rows(origin, destination, flights):
    rows = []
    for fl in flights:
        validate_flights(origin, destination, fl["departureTime"][:10], [fl], "storage")
        segs = fl["segments"]
        rows.append((origin, destination, fl["departureTime"][:10], fl["cabin"], fl["rbd"],
                     fl["miles"], fl["taxes"], fl["currency"], fl["seatsLeft"],
                     ",".join(s["marketingCarrier"] + str(s["flightNumber"]) for s in segs),
                     ",".join(sorted({s["operatingCarrier"] for s in segs})), len(segs),
                     fl["departureTime"], fl["arrivalTime"], fl.get("duration"), json.dumps(fl)))
    return rows


def run_sweep(s, args):
    routes = list(dict.fromkeys(r.strip().upper() for r in args.routes.split(",") if r.strip())) if args.routes else s.DEFAULT_ROUTES
    if not routes or any(not s.re.fullmatch(r"[A-Z]{3}-[A-Z]{3}", r) for r in routes):
        raise ValueError("Routes must be comma-separated ORG-DST airport pairs")
    db = s.DB()
    resumed = getattr(args, "resume_run", None)
    completed = set()
    if resumed:
        try:
            row = db.conn.execute("SELECT routes, days_requested, status FROM scrape_runs WHERE id=?", (resumed,)).fetchone()
            if not row:
                raise ValueError("Unknown run ID")
            original_routes = row[0].split(",")
            if args.routes and routes != original_routes:
                raise ValueError("Resume routes must match the original run")
            routes = original_routes
            latest = db.conn.execute("""SELECT origin, destination, departure_date, cabin, status
                FROM search_observations WHERE id IN (
                  SELECT MAX(id) FROM search_observations WHERE run_id=?
                  GROUP BY origin,destination,departure_date,cabin)""", (resumed,)).fetchall()
            dates = sorted({datetime.strptime(r[2], "%Y-%m-%d").date() for r in latest})
            if (not dates or len(dates) != row[1] + 1 or
                    len(latest) != len(routes) * len(dates) * len(s.CABINS) or
                    dates != requested_dates(dates[0], row[1])):
                raise ValueError("Run has no complete daily manifest; cannot safely resume")
            cells = {}
            for origin, destination, day, cabin, outcome in latest:
                cells.setdefault((origin + "-" + destination, day), {})[cabin] = outcome
            completed = {key for key, cabins in cells.items() if set(cabins) == set(s.CABINS)
                         and all(value in ("available", "no_seats") for value in cabins.values())}
            run_id = resumed
            db.conn.execute("UPDATE scrape_runs SET status='running', finished_at=NULL WHERE id=?", (run_id,))
            db.conn.commit()
            today = dates[0]
            s.log(f"Resuming run #{run_id}; retaining {len(completed)} verified dates and all historical rows")
        except BaseException:
            db.close()
            raise
    else:
        today = datetime.now(timezone.utc).date()
        dates = requested_dates(today, args.days)
        run_id = db.start_run(routes, args.days)
    selected = dates[:args.limit_dates] if args.limit_dates else dates
    stats = dict(anchors_ok=len(completed), anchors_failed=0, dispatchers_ok=0,
                 dispatchers_failed=0,
                 flights_inserted=db.conn.execute("SELECT COUNT(*) FROM award_flights WHERE run_id=?", (run_id,)).fetchone()[0],
                 calendar_inserted=db.conn.execute("SELECT COUNT(*) FROM calendar_prices WHERE run_id=?", (run_id,)).fetchone()[0])
    browser = None
    status = "partial" if len(selected) != len(dates) else "ok"
    pm = None
    solver = getattr(s, "NONECAP_CLIENT", None)
    previous_guard = solver.before_submit if solver is not None else None
    if args.uses_per_proxy:
        s.log("Legacy count-based rotation ignored; using measured clearance yield and cooldown")
    s.log(f"Run #{run_id}: {len(routes)} routes, UTC {today} through {dates[-1]} inclusive; "
          f"{len(dates)} dates/route, testing {len(selected)}; both cabins")

    def wait_idle(seconds, reason):
        s.log(f"Waiting {seconds:.0f}s for {reason}; same run/date retained, no paid submission")
        end = time.monotonic() + max(0, seconds)
        while time.monotonic() < end:
            if browser is not None and time.time() - browser.state.get("issued_at", 0) >= s.REFRESH_AFTER:
                browser.ensure_login()
            time.sleep(min(30, max(0, end - time.monotonic())))

    def open_browser(index):
        nonlocal browser
        if browser:
            browser.close()
            browser = None
        proxy = s.PROXIES[index]
        s.log(f"Opening Chrome on proxy index {index}")
        browser = s.SAABrowser(proxy=proxy, port=s.CDP_PORT)
        browser.ensure_login()
        pm.current = index

    try:
        # Append a manifest before touching the network. If interrupted or only
        # testing, missing dates remain pending, not silently absent/no-seats.
        if not resumed:
            for route in routes:
                origin, destination = route.split("-")
                for date in dates:
                    db.observe(run_id, origin, destination, date.isoformat(), "pending")
        config = getattr(s, "CONFIG", {})
        health_config = dict(config.get("proxy_health", {}))
        if getattr(args, "cooldown", None) is not None:
            health_config["cooldown_seconds"] = args.cooldown
        pm = HealthPolicy(s.PROXIES, Path(s.HOME) / "proxy-health.json", initial=args.proxy,
                          fallback=int(config.get("proxy_index", 0)), settings=Settings.from_config(health_config), log=s.log)
        while True:
            try:
                pm.start(); break
            except NoneCapError as exc:
                if exc.code != "all_proxies_cooling" or exc.retry_after <= 0:
                    raise
                if browser is None:
                    open_browser(pm.current)  # Member-token maintenance only during the rest.
                wait_idle(exc.retry_after, "proxy cooldown")
        budget_config = getattr(s, "NONECAP_CONFIG", {})
        budget = SolveBudget(Path(s.HOME) / "solve-budget.json", run_id,
            hourly=int(budget_config.get("max_solves_per_hour", 16)),
            per_job=int(budget_config.get("max_solves_per_run", 100)),
            daily=int(budget_config.get("max_solves_per_day", 400)),
            audit_path=Path(s.HOME) / "nonecap-events.jsonl",
            runs=db.conn.execute("SELECT id,started_at FROM scrape_runs").fetchall())
        def authorize_paid(proxy):
            delay = budget.wait_seconds()
            if delay > 0:
                raise NoneCapError("hourly_solve_budget_wait", retry_after=delay)
            pm.before_submit(proxy)
            budget.reserve()
        if solver is not None:
            solver.before_submit = authorize_paid
        if browser is None:
            open_browser(pm.current)
        for route in routes:
            origin, destination = route.split("-")
            for date in selected:
                if (route, date.isoformat()) in completed:
                    continue
                flights = cells = None
                detail = "Not attempted"
                attempt = 0
                while attempt < args.attempts:
                    try:
                        if browser is None:
                            open_browser(pm.current)  # Retry or completed-boundary health switch only.
                        flights, cells, detail = search_date(s, browser, origin, destination, date)
                        break
                    except AuthenticationError as exc:
                        stats["anchors_failed"] += 1
                        db.observe(run_id, origin, destination, date.isoformat(), "error", str(exc))
                        raise ScanPaused(f"Shared authentication failed; stopping on {route} {date}: {exc}") from None
                    except ImpervaError as exc:
                        if exc.kind == "solve_rate_wait":
                            if browser.imperva.pending_captcha is not None:
                                raise ScanPaused("Cannot defer an already-submitted CAPTCHA")
                            db.observe(run_id, origin, destination, date.isoformat(), "pending", "Waiting for hourly solve allowance")
                            wait_idle(exc.retry_after, f"{budget.hourly}/hour solve allowance; a fresh challenge for this SAME date will be requested")
                            continue  # Do not consume the date retry budget or rotate to evade its challenge.
                        detail = str(exc)[:300]
                        s.log(f"[{route} {date}] unresolved ({attempt + 1}/{args.attempts}): {detail}")
                        flights = None
                        if exc.pause_scan:
                            stats["anchors_failed"] += 1
                            db.observe(run_id, origin, destination, date.isoformat(), "error", detail)
                            raise ScanPaused(detail) from None
                        if browser and not browser.is_alive():
                            browser.close(); browser = None
                        attempt += 1
                    except Exception as exc:
                        # Do not log response bodies, ENC links, tokens or profile data.
                        detail = str(exc)[:300]
                        s.log(f"[{route} {date}] unresolved ({attempt + 1}/{args.attempts}): {detail}")
                        flights = None
                        if isinstance(exc, ImpervaError) and exc.pause_scan:
                            stats["anchors_failed"] += 1
                            db.observe(run_id, origin, destination, date.isoformat(), "error", detail)
                            raise ScanPaused(detail) from None
                        if browser and not browser.is_alive():
                            s.log("Chrome/CDP is unhealthy; reopening SAME proxy using its private session checkpoint")
                            browser.close()
                            browser = None
                        else:
                            s.log("Retrying in place: retaining Chrome, proxy, booking UA and cookies")
                        # Reopening remains inside the NEXT guarded attempt.
                        # Transport/tripFlow failures never discard a healthy session.
                        attempt += 1
                if flights is None:
                    status = "partial"
                    stats["anchors_failed"] += 1
                    db.observe(run_id, origin, destination, date.isoformat(), "error", detail)
                else:
                    # Only store calendar quotes inside the explicitly requested horizon.
                    cells = [cell for cell in cells if today.isoformat() <= cell[0] <= dates[-1].isoformat()]
                    stats["calendar_inserted"] += db.add_calendar(run_id, origin, destination, cells)
                    stats["flights_inserted"] += db.add_flights(run_id, flight_rows(origin, destination, flights))
                    db.observe(run_id, origin, destination, date.isoformat(), "complete", detail, flights)
                    stats["anchors_ok"] += 1
                    stats["dispatchers_ok"] += int(not detail.startswith("SAA FPR code"))
                    s.log(f"[{route} {date}] verified: {len(flights)} offers; {detail}")
                    if pm.rest_pending and browser.imperva.pending_captcha is not None:
                        raise ScanPaused("Unresolved CAPTCHA; refusing a proxy switch")
                    try:
                        next_index = pm.complete()
                    except NoneCapError as exc:
                        if exc.code != "all_proxies_cooling" or exc.retry_after <= 0:
                            raise
                        wait_idle(exc.retry_after, "proxy cooldown")
                        next_index = pm.start()
                    if next_index is not None:
                        s.log(f"Switching to proxy index {next_index} at a completed-search boundary; retaining per-proxy checkpoints")
                        browser.close()
                        browser = None
                if args.pace:
                    time.sleep(args.pace)
    except AuthenticationError as exc:
        status = "blocked"
        s.log(f"Scan paused for shared authentication: {exc}; remaining dates stay pending")
    except NoneCapError as exc:
        status = "blocked"
        s.log(f"Scan paused by persistent clearance/spending policy: {exc}; no additional paid request")
    except ScanPaused as exc:
        status = "blocked"
        s.log(f"Scan paused rather than skipping protection or rotating proxies: {exc}; resume run #{run_id} after resolution")
    except KeyboardInterrupt:
        status = "interrupted"
    except Exception as exc:
        status = "error"
        s.log(f"Run aborted: {type(exc).__name__}: {str(exc)[:300]}")
    finally:
        try:
            if browser:
                browser.close()
        finally:
            if solver is not None:
                solver.before_submit = previous_guard
            db.finish_run(run_id, status, **stats,
                          notes=f"Daily inclusive coverage; {len(dates)} requested dates per route, "
                                f"{len(selected)} selected. See search_observations for pending/error cells.")
            db.close()
            s.log(f"Run #{run_id} finished ({status}): {stats}")
    return 0 if status == "ok" else 1
